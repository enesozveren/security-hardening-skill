import * as THREE from 'three'
import { OrbitControls } from 'three/addons/controls/OrbitControls.js'
import { CSS2DRenderer } from 'three/addons/renderers/CSS2DRenderer.js'
import { EffectComposer } from 'three/addons/postprocessing/EffectComposer.js'
import { RenderPass } from 'three/addons/postprocessing/RenderPass.js'
import { UnrealBloomPass } from 'three/addons/postprocessing/UnrealBloomPass.js'
import { OutputPass } from 'three/addons/postprocessing/OutputPass.js'
import { C, SEVERITY_COLOR } from './palette'
import { buildRoom, type Room } from './room'
import { AgentFigure } from './agents'
import { CodeMonitor, EvidenceBoard, WallScreen } from './screens'
import type { SocEvent } from '../shared/events'
import type { CharacterKit } from './models'
import type { SocState } from '../state'

interface Packet {
  mesh: THREE.Mesh
  from: THREE.Vector3
  to: THREE.Vector3
  t: number
  dur: number
}

// Fit the room (≈30 units wide) on narrow screens; keep a closer framing on wide ones.
const frustumFor = (aspect: number) => Math.min(30, Math.max(19, 31 / aspect))

export class World {
  readonly scene = new THREE.Scene()
  private camera: THREE.OrthographicCamera
  private renderer: THREE.WebGLRenderer
  private labels: CSS2DRenderer
  private composer: EffectComposer
  private controls: OrbitControls
  private room: Room
  private wall = new WallScreen()
  private board = new EvidenceBoard()
  private code = new CodeMonitor()
  private agents = new Map<string, AgentFigure>()
  private packets: Packet[] = []
  private alarm = 0
  private clock = new THREE.Clock()
  private ledTimer = 0
  private wallDirty = true
  private reducedMotion = window.matchMedia('(prefers-reduced-motion: reduce)').matches
  title = 'Agent SOC'
  /** rigged character models, when public/models/manifest.json is present */
  kit: CharacterKit | null = null

  constructor(private host: HTMLElement, private state: SocState) {
    this.scene.background = new THREE.Color(C.ink)
    this.scene.fog = new THREE.Fog(C.ink, 38, 70)

    const aspect = host.clientWidth / host.clientHeight
    const f = frustumFor(aspect)
    this.camera = new THREE.OrthographicCamera((-f * aspect) / 2, (f * aspect) / 2, f / 2, -f / 2, 0.1, 200)
    this.camera.position.set(22, 20, 24)
    this.camera.lookAt(-1, 0, -1)

    this.renderer = new THREE.WebGLRenderer({ antialias: true, powerPreference: 'high-performance' })
    this.renderer.setPixelRatio(Math.min(window.devicePixelRatio, 2))
    this.renderer.setSize(host.clientWidth, host.clientHeight)
    this.renderer.shadowMap.enabled = true
    this.renderer.shadowMap.type = THREE.PCFSoftShadowMap
    this.renderer.toneMapping = THREE.ACESFilmicToneMapping
    this.renderer.toneMappingExposure = 1.05
    host.appendChild(this.renderer.domElement)

    this.labels = new CSS2DRenderer()
    this.labels.setSize(host.clientWidth, host.clientHeight)
    this.labels.domElement.className = 'label-layer'
    host.appendChild(this.labels.domElement)

    this.composer = new EffectComposer(this.renderer)
    this.composer.addPass(new RenderPass(this.scene, this.camera))
    this.composer.addPass(new UnrealBloomPass(new THREE.Vector2(host.clientWidth, host.clientHeight), 0.7, 0.4, 0.6))
    this.composer.addPass(new OutputPass())

    this.controls = new OrbitControls(this.camera, this.labels.domElement)
    this.controls.target.set(-1, 0, -1)
    this.controls.enableDamping = true
    this.controls.minZoom = 0.6
    this.controls.maxZoom = 3
    this.controls.minPolarAngle = 0.5
    this.controls.maxPolarAngle = 1.2
    this.controls.screenSpacePanning = true

    this.room = buildRoom(this.scene, this.wall, this.board, this.code)
    window.addEventListener('resize', () => this.resize())
  }

  private resize() {
    const w = this.host.clientWidth
    const h = this.host.clientHeight
    const aspect = w / h
    const f = frustumFor(aspect)
    this.camera.left = (-f * aspect) / 2
    this.camera.right = (f * aspect) / 2
    this.camera.top = f / 2
    this.camera.bottom = -f / 2
    this.camera.updateProjectionMatrix()
    this.renderer.setSize(w, h)
    this.labels.setSize(w, h)
    this.composer.setSize(w, h)
  }

  /** Remove every agent and effect (used when a replay is restarted or scrubbed). */
  clear() {
    for (const a of this.agents.values()) a.dispose()
    this.agents.clear()
    for (const p of this.packets) p.mesh.removeFromParent()
    this.packets = []
    this.alarm = 0
    this.board.draw(this.state)
    this.wallDirty = true
  }

  /** Apply one event that the state has already recorded. `instant` skips walking and effects. */
  apply(e: SocEvent, instant = false) {
    const info = this.state.agents.get(e.agent)
    if (!info) return
    let fig = this.agents.get(e.agent)
    if (!fig) {
      fig = new AgentFigure(e.agent, info.label, info.index, this.room, this.kit)
      this.agents.set(e.agent, fig)
      this.scene.add(fig.root)
    } else fig.setLabel(info.label)
    fig.act(e.kind, info.action, instant)
    this.wallDirty = true
    if (e.kind === 'finding' || e.kind === 'fix') {
      this.board.draw(this.state)
      if (e.control) this.wall.pulse(e.control)
    }
    if (instant) return

    if (e.kind === 'finding' && (e.severity === 'critical' || e.severity === 'high')) this.alarm = e.severity === 'critical' ? 1 : 0.6
    const packetTo: Partial<Record<SocEvent['kind'], THREE.Vector3>> = {
      verify: new THREE.Vector3(11.2, 1.6, -5),
      run: new THREE.Vector3(11.2, 1.6, -6),
      finding: new THREE.Vector3(-14.6, 2.5, -1),
      fix: new THREE.Vector3(0, 2.8, -9.5),
      delegate: new THREE.Vector3(-10.5, 1.2, -6.5),
    }
    const to = packetTo[e.kind]
    if (to) {
      const color = e.kind === 'finding' ? SEVERITY_COLOR[e.severity || 'info'] : e.kind === 'fix' ? C.teal : e.kind === 'delegate' ? C.violet : '#7fb2e5'
      this.spawnPacket(fig.chest(), to, color)
    }
  }

  private spawnPacket(from: THREE.Vector3, to: THREE.Vector3, color: string) {
    if (this.reducedMotion) return
    const mesh = new THREE.Mesh(new THREE.SphereGeometry(0.11, 10, 8), new THREE.MeshBasicMaterial({ color, toneMapped: false }))
    mesh.position.copy(from)
    this.scene.add(mesh)
    this.packets.push({ mesh, from, to, t: 0, dur: 0.6 + from.distanceTo(to) / 18 })
  }

  start() {
    const loop = () => {
      requestAnimationFrame(loop)
      const dt = Math.min(this.clock.getDelta(), 0.1)
      this.tick(dt)
    }
    loop()
  }

  private tick(dt: number) {
    for (const a of this.agents.values()) a.update(dt, this.reducedMotion)

    // packets arc from the agent to their destination
    this.packets = this.packets.filter((p) => {
      p.t += dt / p.dur
      if (p.t >= 1) {
        p.mesh.removeFromParent()
        return false
      }
      p.mesh.position.lerpVectors(p.from, p.to, p.t)
      p.mesh.position.y += Math.sin(p.t * Math.PI) * 1.5
      return true
    })

    // server LEDs: a few change every frame so the racks feel busy
    this.ledTimer += dt
    if (this.ledTimer > 0.08) {
      this.ledTimer = 0
      const leds = this.room.leds
      const busy = Math.min(1, this.packets.length / 4)
      const color = new THREE.Color()
      for (let n = 0; n < 8; n++) {
        const i = Math.floor(Math.random() * leds.count)
        const r = Math.random()
        color.set(r < 0.04 + busy * 0.1 ? C.amber : r < 0.7 ? C.teal : '#0b2333')
        leds.setColorAt(i, color)
      }
      if (leds.instanceColor) leds.instanceColor.needsUpdate = true
    }

    // red alarm wash that decays; reduced motion shows a steady, softer tint
    if (this.alarm > 0) {
      this.alarm = Math.max(0, this.alarm - dt * 0.35)
      const pulse = this.reducedMotion ? 0.6 : 0.5 + 0.5 * Math.sin(performance.now() / 140)
      this.room.alarmLight.intensity = this.alarm * pulse * 55
      document.body.style.setProperty('--alarm', String(this.alarm * pulse))
    } else {
      this.room.alarmLight.intensity = 0
      document.body.style.setProperty('--alarm', '0')
    }

    this.code.tick(dt)
    if (this.wallDirty || performance.now() % 200 < 20) {
      this.wall.draw(this.state, this.title)
      this.wallDirty = false
    }
    this.controls.update()
    this.composer.render()
    this.labels.render(this.scene, this.camera)
  }
}
