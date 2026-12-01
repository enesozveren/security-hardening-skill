# Java / Kotlin: Spring Boot, Spring Security

## Built-in defaults
Safe out of the box (do not report unless disabled or bypassed):
- **Spring Security on the classpath** secures every route with form login + HTTP Basic, generates a random dev password, enables CSRF for state-changing requests on session/browser flows, session fixation protection (`migrateSession`), default security headers (`X-Content-Type-Options`, `X-Frame-Options: DENY`, `Cache-Control: no-cache` on secured responses, HSTS over HTTPS), `HttpOnly` session cookie, and a `DelegatingPasswordEncoder` (bcrypt default).
- Spring Data JPA derived queries, `@Query` with `:named`/`?1` parameters and Criteria API are parameterized (C04). Thymeleaf `th:text` / `[[...]]` escape HTML (C05). Jackson does not enable default typing. Spring MVC rejects `;` path params and encoded slashes via `StrictHttpFirewall` (C25).
- Without `spring-boot-starter-security`, **nothing** is protected: no auth, no CSRF, no headers. Check `pom.xml` / `build.gradle(.kts)` first.

Typical disabled/weakened patterns (report): `http.csrf(c -> c.disable())` / `.csrf().disable()` on an app that uses cookie sessions (APIs authenticated only by a bearer header are fine, C06); `.headers(h -> h.frameOptions(f -> f.disable()))`; `http.cors(c -> c.disable())` is harmless, but `allowedOrigins("*")` + `allowCredentials(true)` is a finding (Spring refuses the literal `*` + credentials pair, but `allowedOriginPatterns("*")` + credentials reflects any origin) (C07); `sessionFixation().none()` (C21); `NoOpPasswordEncoder` or `{noop}` passwords outside tests (C01/C26); `.httpBasic()` over plain HTTP (C08).

## Authorization (C02, C11)
```java
@Bean SecurityFilterChain chain(HttpSecurity http) throws Exception {
  return http
    .authorizeHttpRequests(a -> a
        .requestMatchers("/actuator/health/**").permitAll()
        .requestMatchers("/admin/**").hasRole("ADMIN")      // specific rules first
        .requestMatchers(HttpMethod.POST, "/api/**").authenticated()
        .anyRequest().authenticated())                      // default deny; not permitAll()
    .build();
}
```
Traps:
- **Order matters**: first match wins. A broad `.requestMatchers("/api/**").permitAll()` before `/api/admin/**` makes the latter public. Ending with `.anyRequest().permitAll()` is a finding.
- **Matcher/path mismatch**: `antMatchers("/admin")` does not match `/admin/` or `/admin.json` on older Spring (trailing-slash and suffix matching changed in Boot 3 / Spring 6); `mvcMatchers`/`requestMatchers` follow MVC mapping. Servlet path prefix (`spring.mvc.servlet.path`) and multiple `DispatcherServlet`s need `requestMatchers(PathPatternRequestMatcher...)`. In Spring Security 5/6 with Boot 3.x, `requestMatchers(String)` with both MVC and non-MVC servlets throws unless qualified.
- **Multiple `SecurityFilterChain` beans**: only the first matching chain applies; a chain with no `securityMatcher` swallows everything after it. `@Order` and `securityMatcher` decide coverage.
- **`web.ignoring()` / `WebSecurityCustomizer`** removes the path from the whole filter chain (no headers, no auth). Fine for static assets, a finding for APIs.
- **Method security is off unless enabled**: `@PreAuthorize`, `@PostAuthorize`, `@Secured`, `@RolesAllowed` do nothing without `@EnableMethodSecurity` (Boot 3 / Spring Security 6, `prePostEnabled` default true) or legacy `@EnableGlobalMethodSecurity(prePostEnabled = true)`. `@Secured`/`@RolesAllowed` need `securedEnabled`/`jsr250Enabled` flags. Also, method security uses proxies: a `@PreAuthorize` method called via `this.` inside the same class, or on a `private`/`final` method, is not enforced.
- `hasRole("ADMIN")` expects authority `ROLE_ADMIN`; `hasAuthority("ADMIN")` does not add the prefix. Mismatches silently deny or (worse) get "fixed" with `permitAll`.
- Authentication is not ownership: `@GetMapping("/orders/{id}")` + `repo.findById(id)` with no owner check is IDOR (C11). Look for `@PostAuthorize("returnObject.owner == authentication.name")` or `findByIdAndOwnerId`.
- `@PreAuthorize` SpEL that concatenates request data is SpEL injection; `@Query("... #{...}")` SpEL in Spring Data is evaluated at startup from constants only.

## Sinks to grep (with control)
- **SQL/JPQL (C04)**: `createQuery("... " + x)`, `createNativeQuery(` with concatenation or `String.format`, `@Query` with SpEL `#{...}` built from request data, custom repository code using `EntityManager`, `JdbcTemplate.query("..." + x)`, `NamedParameterJdbcTemplate` with concatenated SQL, `Sort.by(userInput)` / `PageRequest` sort property from request (JPQL ORDER BY injection in older versions; allowlist sort fields), `@Query("... ORDER BY :#{#sort}")`. Safe: `:param`, `?1`, Criteria `cb.equal(root.get("x"), v)`, `JPAQueryFactory`.
- **XSS (C05)**: `th:utext`, `[(${x})]`, `Html.escape` missing in manual `ResponseEntity<String>` with `text/html`, `@ResponseBody` returning a `String` with HTML, JSP `${x}` without `<c:out>` / `fn:escapeXml`, FreeMarker `?no_esc`/`<#noautoesc>`, Mustache `{{{x}}}`.
- **SpEL / expression injection (C24)**: `new SpelExpressionParser().parseExpression(userInput)`, `StandardEvaluationContext` (full access; use `SimpleEvaluationContext.forReadOnlyDataBinding()`), `@Value("#{...}")` from request, Thymeleaf `__${x}__` preprocessing and `th:fragment`/`return "view :: " + x` from user input, Spring Cloud Function routing expressions, OGNL/MVEL.
- **Deserialization / XXE (C24)**: `ObjectInputStream.readObject` on request or queue data, Jackson `enableDefaultTyping()` / `activateDefaultTyping(...)` with a permissive validator, `@JsonTypeInfo(use = Id.CLASS)` or `Id.MINIMAL_CLASS` on user-controlled JSON, XStream without `allowTypes`, SnakeYAML `new Yaml()` (use `SafeConstructor`/`LoaderOptions`; Boot's own YAML loading is safe), `DocumentBuilderFactory` / `SAXParserFactory` / `XMLInputFactory` / `TransformerFactory` / `SchemaFactory` without `setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)` and `XMLConstants.FEATURE_SECURE_PROCESSING`, `Unmarshaller` of untrusted XML, Spring's `Jaxb2RootElementHttpMessageConverter` (secure by default in recent versions).
- **Commands (C24)**: `Runtime.getRuntime().exec(String)`, `new ProcessBuilder("sh","-c",...)`, Groovy `GroovyShell.evaluate`, `ScriptEngine.eval`, `javax.script`.
- **Paths/uploads (C25, C13)**: `new File(base, name)`, `Paths.get(base).resolve(userPath)`, `file.getOriginalFilename()` used in a path, zip slip in `ZipEntry.getName()`. `StringUtils.cleanPath(getOriginalFilename())` normalises `..` but a result that still starts with `..` must be rejected; best practice: generate the stored name, then verify `target.normalize().startsWith(base.normalize())` after `toRealPath`.
- **SSRF (C23)**: `RestTemplate.getForObject(userUrl)`, `WebClient.create(userUrl)`, `new URL(x).openStream()`, `HttpClient` with `Redirect.ALWAYS`.
- **Crypto (C26)**: `new Random()`/`Math.random()` for tokens (use `SecureRandom`), `MessageDigest.getInstance("MD5"|"SHA-1")` for passwords, `Cipher.getInstance("AES")` (defaults to ECB) or `"AES/ECB/..."`, static IV, `TrustAllCerts`/`HostnameVerifier` returning true, `SSLContext.getInstance("SSL"|"TLSv1")`.
- **JWT (C01)**: `Jwts.parser().parse(token)` without a key (jjwt unsigned acceptance), `alg: none` handling in custom filters, `NimbusJwtDecoder` without `OAuth2TokenValidator` for issuer/audience, `JwtDecoders.fromIssuerLocation` is fine.

## Mass assignment and binding (C02, C03)
Binding request bodies/forms directly to JPA entities lets clients set `role`, `isAdmin`, `id`, `tenantId`, `version`. Findings: `@RequestBody User user` followed by `repo.save(user)`; `@ModelAttribute Entity` on forms. Fix with DTO/record + explicit mapping, `@JsonIgnore`/`@JsonProperty(access = READ_ONLY)` on sensitive fields, or `@InitBinder` with `binder.setAllowedFields(...)` / `setDisallowedFields("role", "id")`. Jackson `FAIL_ON_UNKNOWN_PROPERTIES=false` is the Boot default, so unknown fields are ignored, but known sensitive fields are not. Add `@Valid` / `@Validated` + Bean Validation (`@NotNull`, `@Size`, `@Pattern`) and check `BindingResult` handling (C03); `@Valid` on a controller method without the starter `spring-boot-starter-validation` does nothing.

## Actuator and management (C14, C12, C32)
`management.endpoints.web.exposure.include=*` (or `env`, `heapdump`, `threaddump`, `loggers`, `beans`, `mappings`, `configprops`, `jolokia`, `shutdown`) on a public port leaks secrets (env/configprops values are masked only by key-name heuristics; `heapdump` contains everything), allows runtime log-level and, with Jolokia/`env` + Spring Cloud, remote code execution paths. Safe: `exposure.include=health,info`, `management.server.port` on an internal interface, `management.endpoint.health.show-details=when-authorized`, `endpoints.web.exposure.include` default (only `health`) untouched. Boot 1.x with `management.security.enabled=false` is a finding. Also `spring.h2.console.enabled=true`, `spring.devtools` in production jars, `server.error.include-stacktrace=always` / `include-message=always` / `include-binding-errors=always` (C14), `spring.jpa.show-sql=true` with parameters logged, Swagger/OpenAPI UI (`/swagger-ui`, `/v3/api-docs`) public in prod.

## Session, cookies, CORS (C21, C09, C07)
```yaml
server:
  servlet.session.cookie: { secure: true, http-only: true, same-site: lax }
  servlet.session.timeout: 30m
  error: { include-stacktrace: never, include-message: never }
  forward-headers-strategy: framework      # only behind a trusted proxy
```
Session fixation is mitigated by default (`changeSessionId`); report `.sessionFixation().none()`. Remember-me with a static key or `TokenBasedRememberMeServices` + MD5 (C21). Logout must be POST with CSRF, `invalidateHttpSession(true)`, `deleteCookies("JSESSIONID")`. CORS: prefer one `CorsConfigurationSource` bean with an explicit origin list, wired through `http.cors(withDefaults())`; `@CrossOrigin(origins = "*")` on controllers with credentialed cookies is a finding. Without `http.cors(...)`, a `CorsFilter`-less app relies on MVC `@CrossOrigin` only, and preflight requests to secured endpoints fail auth.

## Secrets and config (C12, C18)
Search `application.yml`, `application-*.yml`, `application.properties`, `bootstrap.yml`, `src/main/resources`, `docker-compose.yml`, Helm values for `password`, `secret`, `api-key`, `jwt.secret`, `spring.datasource.password`, `spring.security.user.password`, `aws.*`. Committed values are findings unless clearly dev-only and the prod profile overrides them (`${DB_PASSWORD}` placeholders are good). `spring.profiles.active=dev` baked into a prod image, `@Profile("dev")` beans (H2 console, permissive security) reachable in prod. Spring Cloud Config: `spring.cloud.config.server.git.uri` with credentials in the URL, config server endpoints (`/{app}/{profile}`, `/encrypt`, `/decrypt`) unauthenticated, `encrypt.key` committed, Spring Cloud Config path traversal fixed in old versions (C17). `spring.datasource.username=root/sa` with empty password (C18). `.properties` values are logged by `/actuator/configprops` (see above).

## Logging (C16, C17)
Log4Shell-class issues: Log4j 2 before 2.17.1 (CVE-2021-44228 and related), or any version with `log4j2.formatMsgNoLookups=false` forced, logging attacker strings (`${jndi:ldap://...}`). Boot's default Logback is not affected. Check `log4j-core` versions in the resolved tree, not only `pom.xml` (`mvn dependency:tree`, `gradle dependencies`). Also: `logger.info("user " + username)` with raw CR/LF (log forging, C16), logging `Authorization`/passwords/`@RequestBody` entities with `toString()` including secrets (Lombok `@ToString` / `@Data` on entities with password fields: exclude them), Spring `CommonsRequestLoggingFilter` with `includePayload`.

## Dependencies (C17, C33)
`mvn org.owasp:dependency-check-maven:check`, `mvn versions:display-dependency-updates`, `./gradlew dependencyCheckAnalyze` (OWASP plugin), `osv-scanner`, `mvn dependency:tree -Dverbose`. Bump the Spring Boot BOM rather than single artifacts; pinned `spring-core`, `spring-webmvc`, `jackson-databind`, `snakeyaml`, `tomcat-embed-core`, `log4j-core`, `commons-text`, `h2` versions in `<properties>` override the BOM and go stale (Spring4Shell CVE-2022-22965 needs Spring 5.3.17- / JDK 9+ WAR on Tomcat). Supply chain (C33): repositories declared as `http://` or unknown mavenCentral mirrors, `<repository>` entries pointing at personal hosts, SNAPSHOT dependencies, Gradle `dependencyVerification` / checksum files absent, wrapper `distributionUrl` over http, `gradle-wrapper.jar` unexpected.

## Kotlin notes
Same stack. Extra sinks: string templates in queries (`"SELECT ... WHERE n = '$name'"` passed to `jdbcTemplate`/`createNativeQuery`/Exposed `exec`) (C04), `!!` on request data (NPE = 500, C14), `lateinit` auth state, data classes as JPA entities with `var` role fields bound from `@RequestBody`, `kotlinx.serialization` polymorphism (`@Polymorphic`, `classDiscriminator`) is closed by default and safe. Ktor (not Spring): `install(Authentication)` only defines providers, routes need `authenticate { }` blocks (C02); `install(CORS) { anyHost() }`; `install(CSRF)` plugin must be added for cookie sessions; Ktor has no default security headers.

## Common false positives
- `@PreAuthorize` absent when URL-level `authorizeHttpRequests` already restricts the path (check both layers before reporting C02).
- CSRF disabled on a stateless API (`sessionCreationPolicy(STATELESS)` with JWT in header, no cookie auth).
- `permitAll()` on `/login`, `/error`, `/actuator/health`, static resources, OpenAPI docs in non-prod profiles.
- `createNativeQuery` with constants or with values bound by `setParameter`.
- `Math.random()` for UI jitter; `MD5`/`SHA-1` for cache keys, ETags.
- `th:utext` rendering sanitised content (OWASP Java HTML Sanitizer) or constants from `messages.properties` curated by developers.
- `ObjectInputStream` with a `ValidatingObjectInputStream`/`ObjectInputFilter` allowlist.
- Test-scope secrets in `src/test/resources`.
