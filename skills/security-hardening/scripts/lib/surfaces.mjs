// Surface and applicability detection for the inventory: which of the 37 controls have something to assess here,
// with file:line evidence. A marker that hits means "this surface exists — assess the control"; no hit means
// "no signal found" (the assessor still decides; for C27/C28/C32/C34–C36 it usually means not-applicable).
// Patterns come from the control references (references/controls/*.md, "Applies when" notes).
import { extname, basename } from 'node:path'

const CODE_EXT = new Set(['.js', '.mjs', '.cjs', '.jsx', '.ts', '.mts', '.cts', '.tsx', '.vue', '.svelte', '.astro', '.py', '.php', '.rb', '.go', '.java', '.kt', '.cs', '.scala', '.groovy', '.rs', '.swift', '.dart', '.ex', '.exs', '.erb', '.cshtml', '.razor'])
const NATIVE_EXT = new Set(['.c', '.cc', '.cpp', '.cxx', '.h', '.hh', '.hpp', '.m', '.mm'])
const VENDORED = /(^|\/)(third_party|vendor|deps|external|node_modules)\//

// surface kinds: { kind, control, re?: content regex (code files), path?: path regex }
export const SURFACES = [
  // C27 API & messaging
  { kind: 'graphql', control: 'C27', re: /\b(ApolloServer|@apollo\/server|apollo-server|graphql-yoga|createYoga|express-graphql|graphql-http|mercurius|GraphQLModule\.forRoot|makeExecutableSchema|graphene|strawberry\.Schema|ariadne|AddGraphQLServer|gqlgen|postgraphile|HotChocolate)\b/, path: /\.(graphql|gql)$|(^|\/)hasura\/metadata\// },
  { kind: 'websocket', control: 'C27', re: /new\s+(WebSocket\.Server|WebSocketServer)\(|require\(['"]socket\.io['"]\)|from ['"]socket\.io['"]|@WebSocketGateway|@SubscribeMessage|@fastify\/websocket|AsyncWebsocketConsumer|WebsocketConsumer|@app\.websocket|ActionCable|MapHub<|text\/event-stream/ },
  { kind: 'grpc-rpc', control: 'C27', re: /@grpc\/grpc-js|grpc\.(NewServer|server)\(|tonic::transport::Server|@trpc\/server|initTRPC|@connectrpc|"jsonrpc"\s*:\s*"2\.0"/, path: /\.(proto|thrift)$/ },
  { kind: 'webhook-receiver', control: 'C27', re: /constructEvent\(|x-hub-signature|x-slack-signature|stripe-signature|x-twilio-signature|x-shopify-hmac|svix|\.(post|route|all)\(\s*['"][^'"]*(webhook|\/hooks?\/|\/slack\/events)/i },
  { kind: 'queue-consumer', control: 'C27', re: /\bamqplib\b|\bpika\b|kafkajs|confluent_kafka|@KafkaListener|sqs-consumer|ReceiveMessageCommand|@google-cloud\/pubsub|\bbullmq\b|new\s+Worker\(\s*['"]|@shared_task|@(app|celery)\.task|perform_async|Hangfire|@RabbitListener|@Processor\(/ },
  { kind: 'raw-socket-server', control: 'C27', re: /net\.createServer\(|dgram\.createSocket\(|asyncio\.start_server|socketserver\.(TCP|UDP)Server|TcpListener::bind|net\.Listen\(\s*"(tcp|udp)|new\s+ServerSocket\(/ },
  // C28 AI / LLM
  { kind: 'llm-sdk', control: 'C28', re: /['"](openai|@anthropic-ai\/sdk|@google\/genai|@google\/generative-ai|@azure\/openai|@aws-sdk\/client-bedrock-runtime|cohere-ai|@mistralai\/mistralai|groq-sdk|ollama|langchain|@langchain\/[\w-]+|llamaindex)['"]|(from|require\()\s*['"](ai|@ai-sdk\/[\w-]+)['"]|^\s*(from|import)\s+(openai|anthropic|google\.generativeai|langchain\w*|llama_index|mistralai|cohere|groq|litellm|haystack|crewai|autogen)\b|chat\.completions\.create|messages\.create\(|generateText\(|streamText\(|generate_content\(|api\.openai\.com|api\.anthropic\.com/m },
  { kind: 'llm-tools-agents', control: 'C28', re: /\btool_choice\b|\btool_calls\b|bind_tools|create_react_agent|AgentExecutor|DynamicStructuredTool|server\.tool\(|registerTool\(|@modelcontextprotocol\/sdk|FastMCP|\bMcpServer\b|input_schema\s*:/, path: /(^|\/)\.?mcp\.json$|(^|\/)claude_desktop_config\.json$/ },
  { kind: 'vector-rag', control: 'C28', re: /\bpgvector\b|pinecone|weaviate|qdrant|chromadb|\bmilvus\b|\bfaiss\b|lancedb|similarity_search|as_retriever|VectorStoreIndex|embeddings\.create|OpenAIEmbeddings|text-embedding-/ },
  { kind: 'model-artifact', control: 'C28', re: /from_pretrained\(|hf_hub_download|trust_remote_code/, path: /\.(pt|pth|pkl|pickle|ckpt|safetensors|gguf|onnx)$/ },
  // Backend-as-a-service and app builders (see references/stacks/baas-and-builders.md)
  { kind: 'supabase', control: 'C18', re: /@supabase\/(supabase-js|ssr|auth-helpers)|createClient\(\s*(process\.env|import\.meta\.env)\.\w*SUPABASE/, path: /(^|\/)supabase\/(config\.toml|migrations\/)/ },
  { kind: 'firebase', control: 'C18', re: /from\s+['"]firebase\/|require\(['"]firebase-admin['"]\)|from\s+['"]firebase-admin/, path: /(^|\/)(firestore\.rules|storage\.rules|database\.rules\.json|firebase\.json)$/ },
  { kind: 'vibe-builder', control: 'C37', re: /['"]lovable-tagger['"]/, reNames: ['package.json'], path: /(^|\/)\.bolt\/|(^|\/)\.replit$|(^|\/)replit\.nix$/ },
  // C32 platform / deployment
  { kind: 'container', control: 'C32', path: /(^|\/)(Dockerfile[^/]*|Containerfile|[^/]*\.dockerfile|(docker-)?compose[^/]*\.ya?ml)$/ },
  { kind: 'kubernetes', control: 'C32', path: /(^|\/)(Chart\.yaml|values[^/]*\.ya?ml|kustomization\.ya?ml|skaffold\.yaml)$/, re: /^kind:\s*(Deployment|StatefulSet|DaemonSet|Pod|CronJob|Ingress|ClusterRole|Role|RoleBinding|NetworkPolicy)\s*$/m, reExt: ['.yaml', '.yml'] },
  { kind: 'iac', control: 'C32', path: /\.(tf|tfvars|bicep)$|(^|\/)(terragrunt\.hcl|cdk\.json|Pulumi[^/]*\.ya?ml|serverless\.ya?ml|azuredeploy[^/]*\.json)$/, re: /AWSTemplateFormatVersion|Transform:\s*AWS::Serverless/, reExt: ['.yaml', '.yml', '.json', '.template'] },
  { kind: 'paas-config', control: 'C32', path: /(^|\/)(vercel\.json|netlify\.toml|fly\.toml|render\.yaml|Procfile|railway\.json|wrangler\.toml|amplify\.yml)$|^app\.ya?ml$/ },
  { kind: 'web-server-config', control: 'C32', path: /(^|\/)(nginx[^/]*\.conf|httpd[^/]*\.conf|Caddyfile|\.htaccess)$|(^|\/)(conf\.d|sites-(available|enabled))\// },
  // C34 mobile
  { kind: 'android', control: 'C34', path: /(^|\/)AndroidManifest\.xml$/ },
  { kind: 'ios', control: 'C34', path: /(^|\/)(Info\.plist|Podfile|[^/]+\.entitlements)$|\.xcodeproj\// },
  { kind: 'react-native-expo', control: 'C34', re: /['"](react-native|expo)['"]\s*:/, reNames: ['package.json'], path: /(^|\/)(eas\.json|metro\.config\.js)$/ },
  { kind: 'flutter', control: 'C34', re: /^flutter:\s*$/m, reNames: ['pubspec.yaml'] },
  { kind: 'hybrid', control: 'C34', path: /(^|\/)(capacitor\.config\.[jt]s(on)?|ionic\.config\.json)$/ },
  // C35 desktop / IPC
  { kind: 'electron', control: 'C35', re: /['"](electron|electron-builder|@electron-forge\/[\w-]+|electron-updater)['"]\s*:/, reNames: ['package.json'], path: /(^|\/)(electron-builder\.ya?ml|forge\.config\.[jt]s)$/ },
  { kind: 'electron', control: 'C35', re: /\bnew\s+BrowserWindow\(|\bipcMain\.(handle|on)\(/ },
  { kind: 'tauri', control: 'C35', path: /(^|\/)(tauri\.conf\.json5?|src-tauri\/)/ },
  { kind: 'native-desktop', control: 'C35', re: /<(UseWPF|UseWindowsForms)>true|Microsoft\.Maui|CreateNamedPipe|setAsDefaultProtocolClient|CFBundleURLSchemes|x-scheme-handler/ },
  // C36 native code
  { kind: 'c-cpp', control: 'C36', native: true, path: /(^|\/)(CMakeLists\.txt|meson\.build|configure\.ac|binding\.gyp)$|\.vcxproj$/ },
  { kind: 'unsafe-rust', control: 'C36', re: /\bunsafe\s*(\{|fn\b|impl\b)|extern\s+"C"|#\[no_mangle\]/, reExt: ['.rs'] },
  { kind: 'go-cgo-unsafe', control: 'C36', re: /^\s*import\s+"C"\s*$|"unsafe"/m, reExt: ['.go'] },
  { kind: 'python-c-extension', control: 'C36', re: /ext_modules\s*=|Extension\(/, reNames: ['setup.py'], path: /\.pyx$/ },
  { kind: 'jni', control: 'C36', re: /\bSystem\.loadLibrary\(|\bnative\s+\w+\s+\w+\s*\(/, reExt: ['.java', '.kt'] },
]

// Content markers that show a control has something to assess (for controls not decided by SURFACES).
const MARKERS = {
  C13: /multer|formidable|busboy|multipart\/form-data|UploadFile|request\.FILES|MultipartFile|IFormFile|->file\(|\.formData\(\)|ActiveStorage|has_one_attached/,
  C21: /express-session|cookie-session|iron-session|next-auth|NextAuth|@auth\/|SessionMiddleware|SESSION_COOKIE|session\[|req\.session|request\.session|HttpSession|AddSession|Devise|jsonwebtoken|jwt\.(sign|encode)|lucia|passport/,
  C22: /\b(stock|inventory|balance|wallet|coupon|voucher|discount|checkout|payment|paymentIntent|invoice|credits?|quota|refund|redeem|transfer)\b/i,
  C23: /\b(fetch|axios|got|undici|requests|httpx|aiohttp|urllib|HttpClient|WebClient|RestTemplate|Net::HTTP|Faraday|HTTParty|http\.(Get|Post|NewRequest)|curl_init|file_get_contents\(\s*\$)/,
  C24: /\b(child_process|exec(Sync|File)?\(|spawn\(|subprocess|os\.system|Runtime\.getRuntime|Process\.Start|eval\(|new Function\(|pickle|yaml\.load|unserialize\(|ObjectInputStream|BinaryFormatter|DocumentBuilderFactory|lxml|xml2js|render_template_string|Template\()/,
  C25: /\b(readFile|createReadStream|sendFile|res\.download|send_file|send_from_directory|FileResponse|open\(|fopen|file_get_contents|Files\.(read|write)|File\.(Read|Write|Open)|os\.(Open|ReadFile)|extractall|ZipFile|unzipper|adm-zip|tar\.x)/,
  C26: /\b(createCipheriv|createDecipheriv|createHmac|crypto\.subtle|Cipher\.getInstance|cryptography\.|Crypto\.Cipher|Fernet|openssl_encrypt|RandomNumberGenerator|SecureRandom|crypto\/(aes|cipher|hmac)|ring::|jsonwebtoken|jose)\b/,
  C30: /\b(tenant_?[iI]d|tenantId|organization_?[iI]d|organizationId|org_?[iI]d|orgId|workspace_?[iI]d|workspaceId|account_?[iI]d|accountId|company_?[iI]d|teamId|team_id)\b/,
  C31: /<script\b|document\.|window\.|addEventListener\(|localStorage|useState\(|createApp\(|ReactDOM|hydrateRoot/,
}
const ALWAYS = ['C01', 'C02', 'C03', 'C04', 'C05', 'C06', 'C07', 'C08', 'C09', 'C10', 'C11', 'C12', 'C14', 'C15', 'C16', 'C17', 'C18', 'C19', 'C20', 'C29', 'C33', 'C37']

export function detectSurfaces(files, readText, { isTestPath = () => false } = {}) {
  const surfaces = []
  const markerHits = Object.fromEntries(Object.keys(MARKERS).map(k => [k, []]))
  const perKind = {}
  const add = (s, rel, line) => {
    perKind[s.kind] = (perKind[s.kind] || 0) + 1
    if (perKind[s.kind] <= 25) surfaces.push({ kind: s.kind, control: s.control, file: rel, ...(line ? { line } : {}) })
  }
  for (const rel of files) {
    if (VENDORED.test(rel) || isTestPath(rel)) continue
    const ext = extname(rel).toLowerCase(), name = basename(rel)
    const isCode = CODE_EXT.has(ext)
    let text = null
    const getText = () => (text === null ? (text = readText(rel) || '') : text)
    for (const s of SURFACES) {
      if (s.path && s.path.test(rel)) { add(s, rel); continue }
      if (s.native && NATIVE_EXT.has(ext)) { add(s, rel); continue }
      if (!s.re) continue
      const eligible = s.reNames ? s.reNames.includes(name) : s.reExt ? s.reExt.includes(ext) : isCode
      if (!eligible) continue
      const t = getText()
      const m = s.re.exec(t)
      if (m) add(s, rel, t.slice(0, m.index).split('\n').length)
    }
    if (isCode) {
      const t = getText()
      for (const [ctl, re] of Object.entries(MARKERS)) {
        if (markerHits[ctl].length >= 5) continue
        const m = re.exec(t)
        if (m) markerHits[ctl].push(`${rel}:${t.slice(0, m.index).split('\n').length}`)
      }
    }
  }
  const applicability = {}
  for (const c of ALWAYS) applicability[c] = { signal: 'assess', evidence: [] }
  for (const [ctl, ev] of Object.entries(markerHits)) applicability[ctl] = { signal: ev.length ? 'present' : 'no-signal', evidence: ev }
  for (const ctl of ['C27', 'C28', 'C32', 'C34', 'C35', 'C36']) {
    const ev = surfaces.filter(s => s.control === ctl)
    applicability[ctl] = { signal: ev.length ? 'present' : 'no-signal', kinds: [...new Set(ev.map(s => s.kind))], evidence: ev.slice(0, 5).map(s => (s.line ? `${s.file}:${s.line}` : s.file)) }
  }
  return { surfaces, surface_counts: perKind, applicability: Object.fromEntries(Object.entries(applicability).sort(([a], [b]) => a.localeCompare(b))) }
}
