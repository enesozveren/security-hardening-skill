import * as THREE from 'three'
import { CSS2DObject } from 'three/addons/renderers/CSS2DRenderer.js'
import { AGENT_COLORS } from './palette'
import type { Room, Station } from './room'
import type { EventKind } from '../shared/events'
import { CharacterInstance, type CharacterKit } from './models'

const STATION_FOR: Record<EventKind, Station> = {
  session_start: 'screen',
  prompt: 'screen',
  read: 'desk',
  search: 'desk',
  run: 'recon',
  web: 'recon',
  verify: 'rack',
  edit: 'bench',
  fix: 'bench',
  finding: 'board',
  delegate: 'war',
  fail: 'desk',
  waiting: 'desk',
  done: 'desk',
}

const SPEED = 3.4
const RETURN_AFTER = 6 // seconds without new work at a station before walking back to the desk

/** One low-poly analyst: body, visor in the agent's color, and a floating name tag. */
export class AgentFigure {
  readonly root = new THREE.Group()
  readonly color: string
  private body = new THREE.Group()
  private legs: THREE.Mesh[] = []
  private visorMat: THREE.MeshStandardMaterial
  private stripeMat: THREE.MeshStandardMaterial
  private tag: HTMLDivElement
  private tagAction: HTMLSpanElement
  private path: THREE.Vector3[] = []
  private station: Station = 'desk'
  private idleFor = 0
  private phase = Math.random() * 10
  private done = false
  private sinceAct = 0
  private lastAction = ''
  private thinking = false
  private character?: CharacterInstance

  constructor(
    readonly id: string,
    label: string,
    readonly index: number,
    private room: Room,
    kit: CharacterKit | null = null,
  ) {
    this.color = AGENT_COLORS[index % AGENT_COLORS.length]
    // lighter suit + faint self-glow so the figures read against the dark floor
    const suit = new THREE.MeshStandardMaterial({ color: '#5b7398', roughness: 0.55, emissive: '#1b2a44', emissiveIntensity: 0.25 })
    const dark = new THREE.MeshStandardMaterial({ color: '#2b3d5a', roughness: 0.7 })
    this.visorMat = new THREE.MeshStandardMaterial({ color: '#000000', emissive: this.color, emissiveIntensity: 2.4 })
    this.stripeMat = new THREE.MeshStandardMaterial({ color: '#000000', emissive: this.color, emissiveIntensity: 1.2 })

    for (const dx of [-0.13, 0.13]) {
      const leg = new THREE.Mesh(new THREE.BoxGeometry(0.16, 0.62, 0.18), dark)
      leg.geometry.translate(0, -0.31, 0)
      leg.position.set(dx, 0.62, 0)
      leg.castShadow = true
      this.legs.push(leg)
      this.body.add(leg)
    }
    const torso = new THREE.Mesh(new THREE.CapsuleGeometry(0.3, 0.5, 6, 14), suit)
    torso.position.y = 1.08
    torso.castShadow = true
    this.body.add(torso)
    const stripe = new THREE.Mesh(new THREE.BoxGeometry(0.62, 0.05, 0.62), this.stripeMat)
    stripe.position.y = 1.0
    this.body.add(stripe)
    const head = new THREE.Mesh(new THREE.SphereGeometry(0.24, 18, 14), new THREE.MeshStandardMaterial({ color: '#c3cfdc', roughness: 0.6 }))
    head.position.y = 1.72
    head.castShadow = true
    this.body.add(head)
    const visor = new THREE.Mesh(new THREE.BoxGeometry(0.34, 0.08, 0.12), this.visorMat)
    visor.position.set(0, 1.74, 0.19)
    this.body.add(visor)
    this.body.scale.setScalar(1.35)
    this.root.add(this.body)
    if (kit) {
      // a real rigged model replaces the procedural body; the identity ring and tag stay
      this.character = new CharacterInstance(kit, index)
      this.body.visible = false
      this.root.add(this.character.object)
    }
    // identity ring on the floor
    const ring = new THREE.Mesh(new THREE.RingGeometry(0.55, 0.68, 40), new THREE.MeshBasicMaterial({ color: this.color, transparent: true, opacity: 0.7 }))
    ring.rotation.x = -Math.PI / 2
    ring.position.y = 0.02
    this.root.add(ring)

    this.tag = document.createElement('div')
    this.tag.className = 'agent-tag'
    this.tag.style.setProperty('--agent', this.color)
    const name = document.createElement('strong')
    name.textContent = label
    this.tagAction = document.createElement('span')
    this.tag.append(name, this.tagAction)
    const tagObj = new CSS2DObject(this.tag)
    // stagger tag heights so neighbours' tags do not sit on top of each other
    tagObj.position.set(0, 2.9 + (index % 3) * 0.55, 0)
    this.root.add(tagObj)

    const desk = this.deskSpot()
    this.root.position.copy(desk)
    this.faceTowards(desk.clone().add(new THREE.Vector3(0, 0, desk.z < room.aisleZ ? -1 : 1)))
  }

  setLabel(label: string) {
    ;(this.tag.firstChild as HTMLElement).textContent = label
  }

  private deskSpot() {
    return this.room.desks[this.index % this.room.desks.length].clone()
  }

  private stationSpot(station: Station) {
    if (station === 'desk') return this.deskSpot()
    const slots = this.room.stations[station]
    return slots[this.index % slots.length].clone()
  }

  /** React to a new event: show the action and walk to the right part of the room. */
  act(kind: EventKind, action: string, instant = false) {
    this.tagAction.textContent = action
    this.lastAction = action
    this.sinceAct = 0
    this.thinking = false
    this.tag.classList.remove('is-thinking')
    this.tag.classList.toggle('is-alert', kind === 'finding' || kind === 'fail')
    this.tag.classList.toggle('is-waiting', kind === 'waiting')
    this.done = kind === 'done'
    this.visorMat.emissiveIntensity = this.done ? 0.5 : 2.4
    this.idleFor = 0
    const target = STATION_FOR[kind]
    if (target !== this.station || instant) this.goTo(target, instant)
  }

  private goTo(station: Station, instant: boolean) {
    this.station = station
    const dest = this.stationSpot(station)
    if (instant) {
      this.path = []
      this.root.position.copy(dest)
      return
    }
    const from = this.root.position.clone()
    const aisle = this.room.aisleZ
    // walk via the central aisle so nobody crosses through a desk row
    this.path = [new THREE.Vector3(from.x, 0, aisle), new THREE.Vector3(dest.x, 0, aisle), dest]
    if (Math.abs(from.z - aisle) < 0.05) this.path.shift()
  }

  /** Where packets leave from (chest height). */
  chest() {
    return this.root.position.clone().add(new THREE.Vector3(0, 1.1, 0))
  }

  private faceTowards(p: THREE.Vector3) {
    const d = p.clone().sub(this.root.position)
    if (d.lengthSq() > 1e-4) this.root.rotation.y = Math.atan2(d.x, d.z)
  }

  update(dt: number, reducedMotion: boolean) {
    this.phase += dt
    // No hook event exists for thinking. A gap after the last action while the agent is not done
    // is shown as "thinking" so a quiet agent does not look frozen. It is an inference, labelled as such.
    this.sinceAct += dt
    if (!this.done && !this.thinking && this.sinceAct > 4 && this.lastAction && !this.tag.classList.contains('is-waiting')) {
      this.thinking = true
      this.tagAction.textContent = `thinking (last: ${this.lastAction})`
      this.tag.classList.add('is-thinking')
    }
    if (this.character) {
      const working = this.station === 'desk' || this.station === 'bench' || this.station === 'rack' || this.station === 'recon'
      this.character.play(this.path.length ? 'walk' : this.done || !working ? 'idle' : 'work')
      this.character.update(reducedMotion ? dt * 0.5 : dt)
    }
    if (this.path.length) {
      const next = this.path[0]
      const d = next.clone().sub(this.root.position)
      const step = SPEED * dt
      this.faceTowards(next)
      if (d.length() <= step) {
        this.root.position.copy(next)
        this.path.shift()
        if (!this.path.length) this.faceArrival()
      } else this.root.position.add(d.normalize().multiplyScalar(step))
      const swing = reducedMotion ? 0 : Math.sin(this.phase * 11) * 0.5
      this.legs[0].rotation.x = swing
      this.legs[1].rotation.x = -swing
      this.body.position.y = reducedMotion ? 0 : Math.abs(Math.sin(this.phase * 11)) * 0.05
      return
    }
    this.legs[0].rotation.x = this.legs[1].rotation.x = 0
    // working: a small focused bob; done: still
    this.body.position.y = this.done || reducedMotion ? 0 : Math.sin(this.phase * 6) * 0.015
    if (this.station !== 'desk') {
      this.idleFor += dt
      if (this.idleFor > RETURN_AFTER) this.goTo('desk', false)
    }
  }

  private faceArrival() {
    const p = this.root.position
    const look: Record<Station, THREE.Vector3> = {
      desk: new THREE.Vector3(p.x, 0, p.z < this.room.aisleZ ? p.z - 1 : p.z + 1),
      recon: new THREE.Vector3(p.x, 0, p.z + 1),
      bench: new THREE.Vector3(p.x, 0, p.z + 1),
      board: new THREE.Vector3(p.x - 1, 0, p.z),
      rack: new THREE.Vector3(p.x + 1, 0, p.z),
      war: new THREE.Vector3(-10.5, 0, -6.5),
      screen: new THREE.Vector3(p.x, 0, p.z - 1),
    }
    this.faceTowards(look[this.station])
  }

  dispose() {
    this.tag.remove()
    this.root.removeFromParent()
  }
}
