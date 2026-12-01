import * as THREE from 'three'
import { GLTFLoader } from 'three/addons/loaders/GLTFLoader.js'
import { clone as cloneSkinned } from 'three/addons/utils/SkeletonUtils.js'

/**
 * Optional character models. Drop GLB files into public/models/ and describe them in
 * public/models/manifest.json; without a manifest the procedural figures are used.
 *
 * {
 *   "characters": ["Worker_Male.glb", "Worker_Female.glb"],   // rigged humanoids, assigned round-robin
 *   "animations": "UAL_Standard.glb",                          // optional: a GLB whose clips share the rig
 *   "clips": { "idle": "Idle_Loop", "walk": "Walk_Loop", "work": "Sitting_Idle" }  // optional exact names
 *   "credits": "Characters and animations by Quaternius (CC0)"
 * }
 */
export interface ModelManifest {
  characters: string[]
  animations?: string
  clips?: Partial<Record<ClipRole, string>>
  credits?: string
}

export type ClipRole = 'idle' | 'walk' | 'work'

export interface CharacterKit {
  templates: THREE.Object3D[]
  clips: Partial<Record<ClipRole, THREE.AnimationClip>>
  credits?: string
}

const GUESS: Record<ClipRole, RegExp[]> = {
  idle: [/^idle(_loop)?$/i, /idle/i, /stand/i],
  walk: [/^walk(_loop)?$/i, /walk(?!.*back)/i, /jog/i],
  work: [/typ/i, /interact/i, /work/i, /sit.*idle/i, /sitting/i, /use/i, /idle/i],
}

function pick(clips: THREE.AnimationClip[], role: ClipRole, exact?: string) {
  if (exact) return clips.find((c) => c.name === exact)
  for (const re of GUESS[role]) {
    const hit = clips.find((c) => re.test(c.name))
    if (hit) return hit
  }
  return undefined
}

/** Scale so the character is `height` units tall and stands on y = 0. */
function normalize(obj: THREE.Object3D, height: number) {
  const box = new THREE.Box3().setFromObject(obj)
  const size = box.getSize(new THREE.Vector3())
  if (size.y > 0) obj.scale.multiplyScalar(height / size.y)
  const box2 = new THREE.Box3().setFromObject(obj)
  obj.position.y -= box2.min.y
  obj.traverse((o) => {
    const mesh = o as THREE.Mesh
    if (mesh.isMesh) {
      mesh.castShadow = true
      mesh.receiveShadow = true
      mesh.frustumCulled = false // skinned meshes move outside their bind-pose bounds
    }
  })
}

export async function loadCharacterKit(base = 'models/'): Promise<CharacterKit | null> {
  let manifest: ModelManifest
  try {
    const res = await fetch(`${base}manifest.json`, { cache: 'no-store' })
    if (!res.ok) return null
    manifest = await res.json()
    if (!Array.isArray(manifest.characters) || !manifest.characters.length) return null
  } catch {
    return null
  }
  const loader = new GLTFLoader()
  try {
    const chars = await Promise.all(manifest.characters.map((f) => loader.loadAsync(base + f)))
    const animGltf = manifest.animations ? await loader.loadAsync(base + manifest.animations) : null
    const allClips = [...(animGltf?.animations ?? []), ...chars.flatMap((c) => c.animations)]
    const clips: CharacterKit['clips'] = {}
    for (const role of ['idle', 'walk', 'work'] as ClipRole[]) {
      const c = pick(allClips, role, manifest.clips?.[role])
      if (c) clips[role] = c
    }
    const templates = chars.map((g) => {
      normalize(g.scene, 2.4)
      return g.scene
    })
    console.info('[agent-soc] character kit loaded', { characters: templates.length, clips: Object.fromEntries(Object.entries(clips).map(([k, v]) => [k, v?.name])), available: allClips.map((c) => c.name) })
    return { templates, clips, credits: manifest.credits }
  } catch (err) {
    console.warn('[agent-soc] could not load models, using procedural figures', err)
    return null
  }
}

/** A per-agent instance: cloned skinned model + mixer with cross-fading between roles. */
export class CharacterInstance {
  readonly object: THREE.Object3D
  private mixer: THREE.AnimationMixer
  private actions: Partial<Record<ClipRole, THREE.AnimationAction>> = {}
  private current?: ClipRole

  constructor(kit: CharacterKit, index: number) {
    this.object = cloneSkinned(kit.templates[index % kit.templates.length])
    this.mixer = new THREE.AnimationMixer(this.object)
    for (const [role, clip] of Object.entries(kit.clips) as Array<[ClipRole, THREE.AnimationClip]>) {
      this.actions[role] = this.mixer.clipAction(clip)
    }
    this.play('idle')
  }

  play(role: ClipRole) {
    const next = this.actions[role] ?? this.actions.idle
    if (!next || this.current === role) return
    const prev = this.current ? this.actions[this.current] : undefined
    next.reset().setEffectiveWeight(1).fadeIn(0.25).play()
    if (prev && prev !== next) prev.fadeOut(0.25)
    this.current = role
  }

  update(dt: number) {
    this.mixer.update(dt)
  }
}
