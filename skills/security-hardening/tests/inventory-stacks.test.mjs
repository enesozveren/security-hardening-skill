// Entry-point detection for Spring, ASP.NET Core, Rails, Rust, Go and Electron IPC (scripts/lib/entrypoints.mjs).
import { test, describe } from 'node:test'
import assert from 'node:assert/strict'
import { inventoryFiles } from './helpers.mjs'

const eps = (res) => res.json.entry_points
const fp = (e) => e.full_path || e.path
const find = (res, method, full) => eps(res).find(e => e.method === method && fp(e) === full)
const kinds = (res, kind) => eps(res).filter(e => e.kind === kind)

describe('inventory stacks: Java/Kotlin Spring', () => {
  const ctl = `package x;
@RestController
@RequestMapping("/api/admin")
@PreAuthorize("hasRole('ADMIN')")
public class AdminController {
  @GetMapping("/users/{id}")
  public User one(@PathVariable Long id) { return null; }

  @PostMapping(value = "/users", produces = "application/json")
  public User create(@RequestBody UserDto d) { return null; }

  @PermitAll
  @GetMapping(path = {"/health", "/ping"})
  public String health() { return "ok"; }

  @RequestMapping(value = "/multi", method = {RequestMethod.PUT, RequestMethod.DELETE})
  public void multi() {}

  @RequestMapping("/any")
  public void any() {}
}
`
  test('prefix joining, path forms, verbs, arrays', () => {
    const res = inventoryFiles({ 'src/AdminController.java': ctl })
    assert.equal(res.status, 0, res.stderr)
    const g = find(res, 'GET', '/api/admin/users/{id}')
    assert.equal(g.kind, 'spring-route'); assert.equal(g.path, '/users/{id}'); assert.equal(g.signals.id_params, true)
    assert.ok(find(res, 'POST', '/api/admin/users'))
    assert.ok(find(res, 'GET', '/api/admin/health')); assert.ok(find(res, 'GET', '/api/admin/ping'))
    assert.ok(find(res, 'PUT', '/api/admin/multi')); assert.ok(find(res, 'DELETE', '/api/admin/multi'))
    assert.ok(find(res, 'ANY', '/api/admin/any'))
    assert.equal(find(res, 'POST', '/api/admin/users').state_changing, true)
    assert.equal(find(res, 'GET', '/api/admin/users/{id}').state_changing, false)
    assert.equal(eps(res).length, 7)
    assert.ok(res.json.stacks.includes('jvm') && res.json.frameworks.includes('spring'))
  })

  test('auth hints: class-level PreAuthorize, @PermitAll override, method-level Secured, none', () => {
    const res = inventoryFiles({
      'src/AdminController.java': ctl,
      'src/Other.java': '@RestController\npublic class Other {\n  @Secured("ROLE_X")\n  @DeleteMapping("/a/{id}")\n  public void a() {}\n  @GetMapping("/open")\n  public void b() {}\n}\n',
    })
    const cls = find(res, 'GET', '/api/admin/users/{id}')
    assert.equal(cls.signals.auth, true); assert.equal(cls.signals.role, true); assert.match(cls.auth_source, /PreAuthorize on class/)
    const pub = find(res, 'GET', '/api/admin/health')
    assert.equal(pub.signals.auth, false); assert.match(pub.auth_note, /PermitAll/)
    const sec = find(res, 'DELETE', '/a/{id}')
    assert.equal(sec.signals.auth, true); assert.equal(sec.signals.role, true); assert.match(sec.auth_source, /Secured on method/)
    const none = find(res, 'GET', '/open')
    assert.equal(none.signals.auth, false)
    assert.ok(sec.auth_warning, 'annotations are inert without @EnableMethodSecurity')
  })

  test('annotation of the NEXT method does not leak onto the previous one; @EnableMethodSecurity clears the warning', () => {
    const res = inventoryFiles({
      'src/C.kt': '@RestController\nclass C {\n  @GetMapping("/a")\n  fun a() = 1\n\n  @PreAuthorize("isAuthenticated()")\n  @GetMapping("/b")\n  fun b() = 2\n}\n',
      'src/Cfg.java': '@EnableMethodSecurity\nclass Cfg {}\n',
    })
    assert.equal(find(res, 'GET', '/a').signals.auth, false)
    const b = find(res, 'GET', '/b')
    assert.equal(b.signals.auth, true); assert.equal(b.auth_warning, undefined)
  })

  test('negative: commented-out mapping, string literal, @FeignClient interface, test dir', () => {
    const res = inventoryFiles({
      'src/N.java': '@RestController\npublic class N {\n  // @GetMapping("/commented")\n  /* @PostMapping("/block") */\n  String s = "@GetMapping(\\"/in-string\\")";\n  @GetMappingFoo("/x")\n  void f() {}\n}\n',
      'src/Client.java': '@FeignClient(name = "x")\npublic interface Client {\n  @GetMapping("/remote")\n  String r();\n}\n',
      'src/test/java/T.java': '@RestController class T { @GetMapping("/t") void t() {} }\n',
    })
    assert.equal(kinds(res, 'spring-route').length, 0, JSON.stringify(eps(res)))
  })
})

describe('inventory stacks: ASP.NET Core', () => {
  const ctl = `namespace X;
[ApiController]
[Route("api/[controller]")]
[Authorize]
public class OrdersController : ControllerBase
{
    [HttpGet]
    public IActionResult List() => Ok();

    [HttpGet("{id}")]
    public IActionResult Get(int id) => Ok();

    [AllowAnonymous]
    [HttpPost("[action]")]
    public IActionResult Track() => Ok();

    [Authorize(Roles = "Admin")]
    [HttpDelete("{id}")]
    public IActionResult Remove(int id) => Ok();

    [HttpPut("/absolute/path")]
    public IActionResult Abs() => Ok();
}
`
  test('class [Route] prefix with [controller]/[action] tokens, verbs, absolute method path', () => {
    const res = inventoryFiles({ 'Controllers/OrdersController.cs': ctl })
    assert.equal(res.status, 0, res.stderr)
    assert.ok(find(res, 'GET', '/api/orders'))
    assert.ok(find(res, 'GET', '/api/orders/{id}'))
    assert.ok(find(res, 'POST', '/api/orders/track'))
    assert.ok(find(res, 'DELETE', '/api/orders/{id}'))
    assert.ok(find(res, 'PUT', '/absolute/path'))
    assert.equal(kinds(res, 'aspnet-route').length, 5)
    assert.ok(res.json.stacks.includes('dotnet') && res.json.frameworks.includes('aspnet'))
  })

  test('auth: class [Authorize], [AllowAnonymous] turns it off for the method, role from Roles=', () => {
    const res = inventoryFiles({ 'Controllers/OrdersController.cs': ctl })
    assert.equal(find(res, 'GET', '/api/orders').signals.auth, true)
    const anon = find(res, 'POST', '/api/orders/track')
    assert.equal(anon.signals.auth, false); assert.match(anon.auth_note, /AllowAnonymous/)
    const adm = find(res, 'DELETE', '/api/orders/{id}')
    assert.equal(adm.signals.auth, true); assert.equal(adm.signals.role, true)
  })

  test('method-level [Authorize] only protects its own method; AllowAnonymous of a later method does not leak', () => {
    const res = inventoryFiles({ 'C.cs': 'public class PingController : ControllerBase\n{\n  [HttpGet("a")]\n  public IActionResult A() => Ok();\n\n  [Authorize]\n  [HttpGet("b")]\n  public IActionResult B() => Ok();\n}\n' })
    assert.equal(find(res, 'GET', '/a').signals.auth, false)
    assert.equal(find(res, 'GET', '/b').signals.auth, true)
  })

  test('minimal APIs: MapGet/MapPost, MapGroup prefix on the same variable, RequireAuthorization on endpoint and group', () => {
    const res = inventoryFiles({
      'Program.cs': `var app = builder.Build();
app.MapGet("/health", () => "ok");
app.MapPost("/login", Login).AllowAnonymous();
var api = app.MapGroup("/api/v1");
var secured = api.MapGroup("/admin").RequireAuthorization();
api.MapGet("/items/{id}", GetItem);
api.MapDelete("/items/{id}", DeleteItem).RequireAuthorization("Admin");
secured.MapPut("/settings", Save);
app.Run();
`,
    })
    assert.equal(find(res, 'GET', '/health').signals.auth, false)
    assert.equal(find(res, 'POST', '/login').signals.auth, false)
    assert.equal(find(res, 'GET', '/api/v1/items/{id}').signals.auth, false)
    assert.equal(find(res, 'DELETE', '/api/v1/items/{id}').signals.auth, true)
    const s = find(res, 'PUT', '/api/v1/admin/settings')
    assert.equal(s.signals.auth, true); assert.match(s.auth_source, /MapGroup/)
    assert.equal(find(res, 'PUT', '/api/v1/admin/settings').path, '/settings')
  })

  test('negative: commented attribute, string, HttpGetter, services.AddMapPost', () => {
    const res = inventoryFiles({
      'N.cs': 'public class NController {\n  // [HttpGet("/commented")]\n  /* app.MapPost("/block", h); */\n  string s = "[HttpGet(\\"/x\\")]";\n  [HttpGetter("/no")]\n  void F() {}\n}\nservices.AddMapPost("x");\n',
    })
    assert.equal(kinds(res, 'aspnet-route').length, 0, JSON.stringify(eps(res)))
  })
})

describe('inventory stacks: Rails', () => {
  const routes = `Rails.application.routes.draw do
  root 'pages#home'
  get 'health', to: 'health#show'
  post '/webhooks', to: 'webhooks#create'
  resources :orders
  resources :posts, only: [:index, :show]
  resources :comments, except: [:destroy, :new, :edit]
  resource :profile, only: %i[show update]
  namespace :admin do
    resources :users, only: [:index, :destroy]
    scope '/v2' do
      get 'stats', to: 'stats#index'
    end
  end
  # get 'commented', to: 'x#y'
  resources :teams do
    resources :members, only: [:index]
    member do
      post :archive
    end
    get :search, on: :collection
  end
end
`
  const controllers = {
    'app/controllers/application_controller.rb': 'class ApplicationController < ActionController::Base\nend\n',
    'app/controllers/orders_controller.rb': 'class OrdersController < ApplicationController\n  before_action :authenticate_user!\n  skip_before_action :authenticate_user!, only: [:index]\n  def index; end\nend\n',
    'app/controllers/posts_controller.rb': 'class PostsController < ApplicationController\n  before_action :set_post\n  def index; end\nend\n',
    'app/controllers/admin/users_controller.rb': 'class Admin::UsersController < ApplicationController\n  before_action :authenticate_admin!\nend\n',
    'app/controllers/webhooks_controller.rb': 'class WebhooksController < ApplicationController\n  before_action :authenticate_user!, except: [:create]\nend\n',
    'app/controllers/teams_controller.rb': 'class TeamsController < ApplicationController\n  before_action :require_login, only: [:archive]\nend\n',
  }
  const run = () => inventoryFiles({ 'config/routes.rb': routes, ...controllers })

  test('resources expands to 7 REST actions with correct verbs and paths', () => {
    const res = run()
    assert.equal(res.status, 0, res.stderr)
    const orders = eps(res).filter(e => e.view && e.view.startsWith('orders#'))
    assert.equal(orders.length, 7)
    const by = Object.fromEntries(orders.map(e => [e.view.split('#')[1], `${e.method} ${fp(e)}`]))
    assert.deepEqual(by, {
      index: 'GET /orders', create: 'POST /orders', new: 'GET /orders/new', edit: 'GET /orders/:id/edit',
      show: 'GET /orders/:id', update: 'PATCH|PUT /orders/:id', destroy: 'DELETE /orders/:id',
    })
    assert.equal(orders.find(e => e.view === 'orders#update').state_changing, true)
    assert.equal(orders.find(e => e.view === 'orders#show').signals.id_params, true)
    assert.ok(res.json.stacks.includes('ruby') && res.json.frameworks.includes('rails'))
  })

  test('only: / except: / singular resource / root / verb routes', () => {
    const res = run()
    assert.deepEqual(eps(res).filter(e => e.view?.startsWith('posts#')).map(e => `${e.method} ${fp(e)}`).sort(), ['GET /posts', 'GET /posts/:id'])
    assert.deepEqual(eps(res).filter(e => e.view?.startsWith('comments#')).map(e => e.view.split('#')[1]).sort(), ['create', 'index', 'show', 'update'])
    const prof = eps(res).filter(e => e.view?.startsWith('profiles#'))
    assert.deepEqual(prof.map(e => `${e.method} ${fp(e)}`).sort(), ['GET /profile', 'PATCH|PUT /profile'])
    assert.ok(find(res, 'GET', '/'))
    assert.ok(find(res, 'GET', '/health'))
    assert.ok(find(res, 'POST', '/webhooks'))
  })

  test('api_only apps drop new/edit', () => {
    const res = inventoryFiles({ 'config/routes.rb': 'Rails.application.routes.draw do\n  resources :orders\nend\n', 'config/application.rb': 'config.api_only = true\n' })
    assert.deepEqual(eps(res).map(e => e.view.split('#')[1]).sort(), ['create', 'destroy', 'index', 'show', 'update'])
  })

  test('namespace and scope prefixes (do/end depth), module mapped to the controller', () => {
    const res = run()
    assert.deepEqual(eps(res).filter(e => e.view?.startsWith('admin/users#')).map(e => `${e.method} ${fp(e)}`).sort(), ['DELETE /admin/users/:id', 'GET /admin/users'])
    const st = find(res, 'GET', '/admin/v2/stats')
    assert.equal(st.view, 'admin/stats#index')
    // after the namespace's `end`, routes are back at the top level
    assert.ok(find(res, 'GET', '/teams'))
  })

  test('nested resources, member and collection routes', () => {
    const res = run()
    assert.ok(find(res, 'GET', '/teams/:team_id/members'))
    assert.ok(find(res, 'POST', '/teams/:id/archive'))
    assert.ok(find(res, 'GET', '/teams/search'))
  })

  test('auth from the controller: before_action, skip_before_action only:, except:, not an auth filter, none', () => {
    const res = run()
    const o = (act) => eps(res).find(e => e.view === `orders#${act}`)
    assert.equal(o('show').signals.auth, true); assert.match(o('show').auth_source, /authenticate_user!/)
    assert.equal(o('index').signals.auth, false, 'skip_before_action :authenticate_user!, only: [:index]')
    assert.equal(o('index').auth_note.includes('skip_before_action'), true)
    assert.equal(eps(res).find(e => e.view === 'posts#index').signals.auth, false, 'before_action :set_post is not auth')
    assert.equal(eps(res).find(e => e.view === 'admin/users#index').signals.auth, true)
    assert.equal(eps(res).find(e => e.view === 'webhooks#create').signals.auth, false, 'except: [:create]')
    assert.equal(eps(res).find(e => e.view === 'teams#archive').signals.auth, true, 'only: [:archive]')
    assert.equal(eps(res).find(e => e.view === 'teams#index').signals.auth, false)
  })

  test('inherits before_action from ApplicationController; authenticate block in routes.rb', () => {
    const res = inventoryFiles({
      'config/routes.rb': 'Rails.application.routes.draw do\n  resources :reports, only: [:index]\n  authenticate :user do\n    resources :secrets, only: [:index]\n  end\n  resources :open, only: [:index]\nend\n',
      'app/controllers/application_controller.rb': 'class ApplicationController < ActionController::Base\n  before_action :authenticate_user!\nend\n',
      'app/controllers/reports_controller.rb': 'class ReportsController < ApplicationController\nend\n',
      'app/controllers/open_controller.rb': 'class OpenController < ApplicationController\n  skip_before_action :authenticate_user!\nend\n',
    })
    assert.equal(eps(res).find(e => e.view === 'reports#index').signals.auth, true)
    const sec = eps(res).find(e => e.view === 'secrets#index')
    assert.equal(sec.signals.auth, true); assert.match(sec.auth_source, /authenticate block/)
    assert.equal(eps(res).find(e => e.view === 'open#index').signals.auth, false)
  })

  test('negative: commented-out route, route-like local variable, string mentioning a route', () => {
    const res = inventoryFiles({ 'config/routes.rb': 'Rails.application.routes.draw do\n  # get "hidden", to: "x#y"\n  # resources :ghosts\n  get_user = 1\n  resources_count = 3\n  puts "get \'/nope\'"\nend\n' })
    assert.equal(kinds(res, 'rails-route').length, 0, JSON.stringify(eps(res)))
  })
})

describe('inventory stacks: Rust', () => {
  test('axum: one entry per verb, nest prefix, route_layer auth covers earlier routes, extractor auth', () => {
    const res = inventoryFiles({
      'Cargo.toml': '[package]\nname = "x"\n',
      'src/main.rs': `use axum::{routing::get, Router};
async fn me(user: AuthUser) -> Json<Me> { todo!() }
async fn show() {}
async fn remove() {}
async fn login() {}
fn app() -> Router {
    Router::new()
        .route("/login", post(login))
        .nest("/api", Router::new()
            .route("/users/:id", get(show).delete(remove))
            .route("/me", get(me))
            .route_layer(middleware::from_fn(require_auth)))
}
`,
    })
    assert.equal(res.status, 0, res.stderr)
    const g = find(res, 'GET', '/api/users/:id'), d = find(res, 'DELETE', '/api/users/:id')
    assert.ok(g && d); assert.equal(g.path, '/users/:id'); assert.equal(d.state_changing, true)
    assert.equal(g.signals.auth, true); assert.match(g.auth_source, /route_layer/)
    assert.equal(find(res, 'GET', '/api/me').signals.auth, true)
    const login = find(res, 'POST', '/login')
    assert.equal(login.signals.auth, false)
    assert.ok(res.json.frameworks.includes('axum') && res.json.stacks.includes('rust'))
  })

  test('axum: auth only from a handler extractor', () => {
    const res = inventoryFiles({ 'src/main.rs': 'use axum::Router;\nasync fn me(user: AuthUser) {}\nasync fn pub_() {}\nfn r() -> Router { Router::new().route("/me", get(me)).route("/pub", get(pub_)) }\n' })
    assert.equal(find(res, 'GET', '/me').signals.auth, true)
    assert.match(find(res, 'GET', '/me').auth_source, /extractor/)
    assert.equal(find(res, 'GET', '/pub').signals.auth, false)
  })

  test('actix-web / rocket attribute macros and actix resource/route with scope prefix and wrap', () => {
    const res = inventoryFiles({
      'src/handlers.rs': 'use actix_web::{get, post};\n#[post("/login")]\nasync fn login() {}\n#[get("/account")]\nasync fn account(user: AuthUser) {}\n#[get(path = "/open")]\nasync fn open() {}\n',
      'src/main.rs': `use actix_web::{web, App};
fn cfg(c: &mut web::ServiceConfig) {
    c.service(web::scope("/api")
        .wrap(HttpAuthentication::bearer(validator))
        .route("/items", web::get().to(list))
        .service(web::resource("/items/{id}").route(web::put().to(upd)).route(web::delete().to(del))));
    c.route("/health", web::get().to(health));
}
`,
    })
    assert.ok(find(res, 'POST', '/login')); assert.equal(find(res, 'POST', '/login').signals.auth, false)
    assert.equal(find(res, 'GET', '/account').signals.auth, true)
    assert.ok(find(res, 'GET', '/open'))
    const it = find(res, 'GET', '/api/items'); assert.ok(it); assert.equal(it.signals.auth, true)
    assert.ok(find(res, 'PUT', '/api/items/{id}')); assert.ok(find(res, 'DELETE', '/api/items/{id}'))
    const h = find(res, 'GET', '/health'); assert.equal(h.signals.auth, false)
    assert.ok(res.json.frameworks.includes('actix-web'))
  })

  test('negative: commented route, #[derive(get)], route_layer is not a route', () => {
    const res = inventoryFiles({ 'src/main.rs': 'use axum::Router;\n// #[get("/commented")]\n// .route("/c", get(h))\n#[derive(get)]\nstruct S;\nfn r() { let a = Router::new().route_layer(auth); }\n' })
    assert.equal(kinds(res, 'rust-route').length, 0, JSON.stringify(eps(res)))
  })
})

describe('inventory stacks: Go', () => {
  test('net/http: Go 1.22 method patterns, plain HandleFunc is ANY', () => {
    const res = inventoryFiles({ 'main.go': 'package main\nimport "net/http"\nfunc main() {\n  mux := http.NewServeMux()\n  mux.HandleFunc("POST /api/users/{id}", h.Update)\n  mux.HandleFunc("GET /api/users", h.List)\n  mux.HandleFunc("/legacy", h.Legacy)\n}\n' })
    const p = find(res, 'POST', '/api/users/{id}')
    assert.equal(p.kind, 'go-route'); assert.equal(p.state_changing, true); assert.equal(p.signals.id_params, true)
    assert.ok(find(res, 'GET', '/api/users'))
    assert.equal(find(res, 'ANY', '/legacy').state_changing, true)
    assert.ok(res.json.stacks.includes('go'))
  })

  test('chi / fiber Title-case verbs, chi Route closure prefix, Use(auth) in the block', () => {
    const res = inventoryFiles({
      'router.go': `package api
import "github.com/go-chi/chi/v5"
func Routes() chi.Router {
  r := chi.NewRouter()
  r.Get("/public", pub)
  r.Route("/api", func(r chi.Router) {
    r.Get("/open", open)
    r.Group(func(r chi.Router) {
      r.Use(jwtauth.Verifier(tokenAuth))
      r.Use(AuthMiddleware)
      r.Post("/orders", create)
      r.Get("/orders/{id}", show)
    })
  })
  return r
}
`,
    })
    assert.equal(find(res, 'GET', '/public').signals.auth, false)
    assert.equal(find(res, 'GET', '/api/open').signals.auth, false)
    const c = find(res, 'POST', '/api/orders')
    assert.equal(c.signals.auth, true); assert.match(c.auth_source, /Use\(/)
    assert.equal(find(res, 'GET', '/api/orders/{id}').signals.auth, true)
    assert.ok(res.json.frameworks.includes('chi'))
  })

  test('gin / echo uppercase verbs, group prefix from `g := r.Group("/x")`, nested groups, group middleware', () => {
    const res = inventoryFiles({
      'main.go': `package main
import "github.com/gin-gonic/gin"
func main() {
  r := gin.Default()
  r.GET("/ping", ping)
  v1 := r.Group("/api/v1")
  v1.POST("/login", login)
  admin := v1.Group("/admin", AuthRequired())
  admin.DELETE("/users/:id", del)
  admin.Any("/x", any)
}
`,
    })
    assert.ok(find(res, 'GET', '/ping'))
    const l = find(res, 'POST', '/api/v1/login'); assert.equal(l.path, '/login'); assert.equal(l.signals.auth, false)
    const d = find(res, 'DELETE', '/api/v1/admin/users/:id'); assert.equal(d.signals.auth, true)
    assert.ok(find(res, 'ANY', '/api/v1/admin/x'))
    assert.ok(res.json.frameworks.includes('gin'))
  })

  test('gorilla/mux: .Methods per verb, Subrouter prefix', () => {
    const res = inventoryFiles({ 'main.go': 'package main\nimport "github.com/gorilla/mux"\nfunc main() {\n  r := mux.NewRouter()\n  api := r.PathPrefix("/api").Subrouter()\n  api.HandleFunc("/items/{id}", h).Methods("GET", "DELETE")\n  r.Path("/ping").Methods("GET").HandlerFunc(p)\n}\n' })
    assert.ok(find(res, 'GET', '/api/items/{id}')); assert.ok(find(res, 'DELETE', '/api/items/{id}'))
    assert.ok(find(res, 'GET', '/ping'))
    assert.ok(res.json.frameworks.includes('gorilla-mux'))
  })

  test('fiber: app.Get with group prefix', () => {
    const res = inventoryFiles({ 'main.go': 'package main\nimport "github.com/gofiber/fiber/v2"\nfunc main() {\n  app := fiber.New()\n  api := app.Group("/api")\n  api.Get("/users", list)\n  app.Post("/hook", hook)\n}\n' })
    assert.ok(find(res, 'GET', '/api/users')); assert.ok(find(res, 'POST', '/hook'))
  })

  test('negative: commented route, cache.Get("session:1"), http.Get of a URL, route-looking string', () => {
    const res = inventoryFiles({ 'main.go': 'package main\nfunc f() {\n  // r.GET("/commented", h)\n  /* r.Post("/block", h) */\n  v := cache.Get("session:1")\n  resp, _ := http.Get("https://example.com/x")\n  fmt.Fprintf(w, "/not a route")\n  s := `r.GET("/raw", h)`\n}\n' })
    assert.equal(kinds(res, 'go-route').length, 0, JSON.stringify(eps(res)))
  })
})

describe('inventory stacks: Electron IPC', () => {
  test('ipcMain.handle / on / once become IPC entry points with ipc: paths', () => {
    const res = inventoryFiles({
      'package.json': '{"name":"app","dependencies":{"electron":"^30.0.0"}}',
      'src/main/ipc.js': "const { ipcMain } = require('electron')\nipcMain.handle('doc:open', async (e, id) => {})\nipcMain.on(\"shell:run\", (e, cmd) => {})\nipcMain.once(`init`, () => {})\nipcMain.handle(Channels.SAVE, async () => {})\n",
    })
    const open = find(res, 'IPC', 'ipc:doc:open')
    assert.equal(open.kind, 'electron-ipc'); assert.equal(open.path, 'ipc:doc:open'); assert.equal(open.ipc_api, 'handle')
    assert.equal(open.file, 'src/main/ipc.js'); assert.equal(open.line, 2)
    assert.ok(open.signals && 'auth' in open.signals && 'validation' in open.signals)
    assert.ok(find(res, 'IPC', 'ipc:shell:run')); assert.ok(find(res, 'IPC', 'ipc:init'))
    assert.ok(find(res, 'IPC', 'ipc:Channels.SAVE'))
    assert.equal(kinds(res, 'electron-ipc').length, 4)
    assert.ok(res.json.frameworks.includes('electron'))
  })

  test('works in TypeScript too and gets validation signals from the handler body', () => {
    const res = inventoryFiles({ 'main.ts': "import { ipcMain } from 'electron'\nipcMain.handle('user:update', async (_e, raw) => { const d = schema.parse(raw) })\n" })
    assert.equal(find(res, 'IPC', 'ipc:user:update').signals.validation, true)
  })

  test('negative: ipcRenderer.invoke, commented handler, string mention', () => {
    const res = inventoryFiles({ 'preload.js': "const { ipcRenderer } = require('electron')\nipcRenderer.invoke('doc:open')\n// ipcMain.handle('commented', () => {})\nconst s = \"ipcMain.handle('instring', f)\"\nmyipcMain.handle('x', f)\n" })
    assert.equal(kinds(res, 'electron-ipc').length, 0, JSON.stringify(eps(res)))
  })
})
