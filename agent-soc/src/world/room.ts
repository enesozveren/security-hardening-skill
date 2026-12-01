import * as THREE from 'three'
import { C } from './palette'
import type { CodeMonitor, EvidenceBoard, WallScreen } from './screens'

export type Station = 'desk' | 'recon' | 'bench' | 'board' | 'rack' | 'war' | 'screen'

export interface Room {
  group: THREE.Group
  desks: THREE.Vector3[] // seat positions (where an agent stands/sits)
  stations: Record<Exclude<Station, 'desk'>, THREE.Vector3[]>
  aisleZ: number
  leds: THREE.InstancedMesh
  alarmLight: THREE.PointLight
  lamps: THREE.PointLight[]
}

const mat = (color: string, opts: Partial<THREE.MeshStandardMaterialParameters> = {}) =>
  new THREE.MeshStandardMaterial({ color, roughness: 0.85, metalness: 0.05, ...opts })

function box(w: number, h: number, d: number, m: THREE.Material, x = 0, y = 0, z = 0) {
  const mesh = new THREE.Mesh(new THREE.BoxGeometry(w, h, d), m)
  mesh.position.set(x, y, z)
  mesh.castShadow = true
  mesh.receiveShadow = true
  return mesh
}

function glow(color: string, intensity = 1.6) {
  return new THREE.MeshStandardMaterial({ color: '#000000', emissive: color, emissiveIntensity: intensity, roughness: 1 })
}

export function buildRoom(scene: THREE.Scene, wall: WallScreen, board: EvidenceBoard, code: CodeMonitor): Room {
  const g = new THREE.Group()
  scene.add(g)

  // shell ------------------------------------------------------------------
  const floor = new THREE.Mesh(new THREE.PlaneGeometry(30, 20), mat(C.floor, { roughness: 0.6, metalness: 0.2 }))
  floor.rotation.x = -Math.PI / 2
  floor.receiveShadow = true
  g.add(floor)
  // cable trays in the floor: thin teal lines the data packets travel along
  const tray = glow(C.teal, 0.35)
  g.add(box(22, 0.02, 0.06, tray, -1, 0.011, 1))
  g.add(box(0.06, 0.02, 14, tray, 9, 0.011, 0))

  const wallMat = mat(C.wall)
  g.add(box(30, 5.2, 0.3, wallMat, 0, 2.6, -10)) // back
  g.add(box(0.3, 5.2, 20, wallMat, -15, 2.6, 0)) // left
  // trim light along the top of the back wall
  g.add(box(30, 0.06, 0.08, glow(C.teal, 0.6), 0, 5.15, -9.8))

  // wall screen ---------------------------------------------------------------
  const frame = box(13.2, 5.7, 0.2, mat('#0a1320'), 0, 2.85, -9.78)
  g.add(frame)
  const screen = new THREE.Mesh(new THREE.PlaneGeometry(12.8, 5.37), new THREE.MeshBasicMaterial({ map: wall.texture, toneMapped: false }))
  screen.position.set(0, 2.85, -9.66)
  g.add(screen)

  // evidence board on the left wall
  const boardMesh = new THREE.Mesh(new THREE.PlaneGeometry(6.4, 3.47), new THREE.MeshStandardMaterial({ map: board.texture, roughness: 0.9, emissive: '#ffffff', emissiveMap: board.texture, emissiveIntensity: 0.35 }))
  boardMesh.rotation.y = Math.PI / 2
  boardMesh.position.set(-14.83, 2.5, -1)
  g.add(boardMesh)

  // desks: two rows of three, aisle between them --------------------------------
  const deskMat = mat(C.desk, { roughness: 0.5, metalness: 0.3 })
  const monitorMat = new THREE.MeshBasicMaterial({ map: code.texture, toneMapped: false })
  const desks: THREE.Vector3[] = []
  const lamps: THREE.PointLight[] = []
  const rows = [-2.4, 4.2]
  const cols = [-6, -1.5, 3]
  for (const z of rows) {
    for (const x of cols) {
      const facing = z < 1 ? 1 : -1 // back row faces the aisle (towards +z), front row faces back
      g.add(box(3, 0.08, 1.4, deskMat, x, 0.9, z))
      g.add(box(0.08, 0.9, 1.2, deskMat, x - 1.42, 0.45, z))
      g.add(box(0.08, 0.9, 1.2, deskMat, x + 1.42, 0.45, z))
      for (const dx of [-0.6, 0.6]) {
        const mon = new THREE.Mesh(new THREE.PlaneGeometry(1.05, 0.66), monitorMat)
        mon.position.set(x + dx, 1.42, z - facing * 0.45)
        mon.rotation.y = facing === 1 ? 0 : Math.PI
        g.add(mon)
        const back = box(1.1, 0.7, 0.05, mat('#0a1320'), x + dx, 1.42, z - facing * 0.48)
        g.add(back)
      }
      // sodium task lamp
      const lamp = new THREE.PointLight(C.amber, 6, 4.2, 2)
      lamp.position.set(x + 1.1, 1.6, z)
      g.add(lamp)
      lamps.push(lamp)
      g.add(box(0.12, 0.12, 0.12, glow(C.amber, 2.2), x + 1.1, 1.55, z))
      desks.push(new THREE.Vector3(x, 0, z + facing * 1.05))
    }
  }

  // recon console (left front) -------------------------------------------------
  g.add(box(2.4, 1.1, 0.8, mat('#1a2a42', { metalness: 0.4 }), -11, 0.55, 6.5))
  const reconScreen = new THREE.Mesh(new THREE.PlaneGeometry(2.2, 0.9), monitorMat)
  reconScreen.position.set(-11, 1.6, 6.15)
  reconScreen.rotation.y = Math.PI
  g.add(reconScreen)

  // blue-team bench (right front) ------------------------------------------------
  g.add(box(3.2, 0.08, 1.2, deskMat, 5.4, 0.95, 7.2))
  g.add(box(3.2, 0.9, 0.1, mat('#1a2a42'), 5.4, 0.45, 7.75))
  g.add(box(3.2, 0.04, 0.04, glow(C.teal, 1.2), 5.4, 1.0, 6.62))

  // war-room table (back left, under a violet strip) ------------------------------
  const table = new THREE.Mesh(new THREE.CylinderGeometry(1.5, 1.5, 0.08, 40), deskMat)
  table.position.set(-10.5, 0.85, -6.5)
  g.add(table)
  g.add(new THREE.Mesh(new THREE.CylinderGeometry(0.15, 0.25, 0.85, 12), deskMat).translateX(-10.5).translateY(0.42).translateZ(-6.5))
  const ring = new THREE.Mesh(new THREE.TorusGeometry(1.5, 0.03, 8, 64), glow(C.violet, 1.4))
  ring.rotation.x = Math.PI / 2
  ring.position.set(-10.5, 0.9, -6.5)
  g.add(ring)

  // server room behind a glass partition (right) -----------------------------------
  // the partition stops at z = -2 so the aisle (z ≈ 0.9) stays open as the server-room door
  const glass = new THREE.Mesh(new THREE.BoxGeometry(0.06, 3.2, 7), new THREE.MeshPhysicalMaterial({ color: '#6fb6d8', transparent: true, opacity: 0.12, roughness: 0.1, metalness: 0, transmission: 0.2 }))
  glass.position.set(9.5, 1.6, -5.5)
  g.add(glass)
  g.add(box(0.08, 0.05, 7, glow(C.teal, 0.8), 9.5, 3.2, -5.5))
  const rackMat = mat('#0b1524', { metalness: 0.5, roughness: 0.4 })
  const rackXs = [11.2, 13.2]
  const rackZs = [-8, -6, -4]
  const ledGeo = new THREE.BoxGeometry(0.06, 0.04, 0.02)
  const ledMat = new THREE.MeshBasicMaterial({ toneMapped: false })
  const leds = new THREE.InstancedMesh(ledGeo, ledMat, rackXs.length * rackZs.length * 24)
  let li = 0
  const m4 = new THREE.Matrix4()
  for (const x of rackXs) {
    for (const z of rackZs) {
      g.add(box(1.1, 2.6, 1.6, rackMat, x, 1.3, z))
      for (let r = 0; r < 12; r++) {
        for (const dz of [-0.4, 0.4]) {
          m4.makeTranslation(x - 0.56, 0.35 + r * 0.18, z + dz)
          leds.setMatrixAt(li, m4)
          leds.setColorAt(li, new THREE.Color(C.teal))
          li++
        }
      }
    }
  }
  g.add(leds)

  // lighting ---------------------------------------------------------------------
  scene.add(new THREE.HemisphereLight('#7393c4', '#1a2a40', 1.1))
  scene.add(new THREE.AmbientLight('#3b5277', 0.6))
  const key = new THREE.DirectionalLight('#b6d2ff', 1.0)
  key.position.set(8, 14, 10)
  key.castShadow = true
  key.shadow.mapSize.set(1024, 1024)
  key.shadow.camera.left = -18
  key.shadow.camera.right = 18
  key.shadow.camera.top = 14
  key.shadow.camera.bottom = -14
  scene.add(key)
  const screenWash = new THREE.PointLight(C.teal, 14, 14, 1.6)
  screenWash.position.set(0, 3, -7.5)
  g.add(screenWash)
  const serverWash = new THREE.PointLight('#4fa3ff', 8, 9, 1.8)
  serverWash.position.set(12, 3, -4)
  g.add(serverWash)
  const alarmLight = new THREE.PointLight(C.alarm, 0, 30, 1.2)
  alarmLight.position.set(0, 4.5, 0)
  g.add(alarmLight)

  return {
    group: g,
    desks,
    stations: {
      recon: [new THREE.Vector3(-11.6, 0, 5.5), new THREE.Vector3(-10.4, 0, 5.5)],
      bench: [new THREE.Vector3(4.6, 0, 6.2), new THREE.Vector3(6.2, 0, 6.2)],
      board: [new THREE.Vector3(-13.4, 0, -2), new THREE.Vector3(-13.4, 0, 0)],
      rack: [new THREE.Vector3(10.2, 0, -7), new THREE.Vector3(10.2, 0, -5), new THREE.Vector3(10.2, 0, -3)],
      war: [new THREE.Vector3(-10.5, 0, -4.6), new THREE.Vector3(-12.3, 0, -6.5), new THREE.Vector3(-8.7, 0, -6.5)],
      screen: [new THREE.Vector3(-1.5, 0, -8.2), new THREE.Vector3(1.5, 0, -8.2)],
    },
    aisleZ: 0.9,
    leds,
    alarmLight,
    lamps,
  }
}
