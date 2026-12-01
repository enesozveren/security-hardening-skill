import './style.css'
import { SocState } from './state'
import { World } from './world/world'
import { Hud } from './ui/hud'
import { ReplayPlayer, parseRecording } from './sources/replay'
import { collectorRunning, connectLive, listRecordings } from './sources/live'
import type { SocEvent } from './shared/events'
import { loadCharacterKit } from './world/models'

const state = new SocState()
const world = new World(document.getElementById('stage')!, state)
const hud = new Hud(state)
world.start()

const $ = <T extends HTMLElement>(id: string) => document.getElementById(id) as T

function dispatch(e: SocEvent, instant: boolean) {
  state.apply(e)
  world.apply(e, instant)
  if (!instant) hud.push(e)
}

// ---------------------------------------------------------------- replay mode
const transport = $('transport')
const playBtn = $<HTMLButtonElement>('play')
const scrub = $<HTMLInputElement>('scrub')
const clock = $('clock')
const speedSel = $<HTMLSelectElement>('speed')
const recSel = $<HTMLSelectElement>('recording')
let player: ReplayPlayer | null = null

function fmt(ms: number) {
  const s = Math.floor(ms / 1000)
  return `${Math.floor(s / 60)}:${String(s % 60).padStart(2, '0')}`
}

async function startReplay(url: string, label: string) {
  transport.hidden = false
  $('notice').hidden = true
  const scripted = url.includes('demo/')
  hud.setStatus('replay', scripted ? 'Scripted demo: real findings, invented timeline' : `Replay of ${label}`)
  world.title = `Replay: ${label}`
  if (!player) {
    player = new ReplayPlayer({
      apply: (e, instant) => dispatch(e, instant),
      reset: () => {
        state.reset()
        world.clear()
      },
      progress: (at, total, playing) => {
        scrub.max = String(total)
        if (document.activeElement !== scrub) scrub.value = String(at)
        clock.textContent = `${fmt(at)} / ${fmt(total)}`
        playBtn.textContent = playing ? 'Pause' : at >= total && total > 0 ? 'Replay' : 'Play'
        playBtn.setAttribute('aria-pressed', String(playing))
      },
    })
    playBtn.addEventListener('click', () => player!.toggle())
    scrub.addEventListener('input', () => player!.seek(Number(scrub.value)))
    speedSel.addEventListener('change', () => (player!.speed = Number(speedSel.value)))
    player.speed = Number(speedSel.value)
  }
  const res = await fetch(url, { cache: 'no-store' })
  if (!res.ok) {
    showNotice(`Could not load the recording ${label} (HTTP ${res.status}).`)
    return
  }
  player.load(parseRecording(await res.text()))
  // ?at=<seconds> starts the replay at that point of the recording (handy for screenshots and links)
  const at = Number(new URLSearchParams(location.search).get('at'))
  if (at > 0) player.seek(at * 1000)
  hud.render()
  player.toggle()
}

async function fillRecordings(current?: string) {
  const names = await listRecordings()
  const options = [{ value: 'demo/clinic-harden.jsonl', label: 'Scripted demo (not a recording)' }, ...names.map((n) => ({ value: `api/recordings/${n}`, label: n }))]
  recSel.replaceChildren(...options.map((o) => new Option(o.label, o.value, false, o.value === current)))
  recSel.onchange = () => startReplay(recSel.value, recSel.selectedOptions[0].text)
}

// ------------------------------------------------------------------ live mode
function showNotice(text: string) {
  const n = $('notice')
  $('notice-text').textContent = text
  n.hidden = false
}

async function startLive() {
  if (!(await collectorRunning())) {
    hud.setStatus('offline', 'Collector offline')
    showNotice('The collector is not running, so there is nothing live to show. Start it with "npm run collector" in this folder and reload, or watch the demo recording.')
    hud.render()
    return
  }
  world.title = 'Live: agent SOC'
  hud.render()
  connectLive(
    (e) => dispatch(e, false),
    (s, detail) => hud.setStatus(s, s === 'live' ? `Live, recording to ${detail ?? 'disk'}` : s === 'connecting' ? 'Connecting to collector' : 'Collector offline'),
  )
}

$('watch-demo').addEventListener('click', () => {
  fillRecordings('demo/clinic-harden.jsonl')
  startReplay('demo/clinic-harden.jsonl', 'scripted demo, not a real recording')
})
$('retry').addEventListener('click', () => location.reload())

const params = new URLSearchParams(location.search)
const replay = params.get('replay')
// Load optional character models first so every agent gets the same look from the start.
loadCharacterKit().then((kit) => {
  world.kit = kit
  if (replay) {
    fillRecordings(replay)
    startReplay(replay, replay.split('/').pop() || replay)
  } else startLive()
})
