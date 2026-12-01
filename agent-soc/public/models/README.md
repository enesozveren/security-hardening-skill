# Character models (optional)

Without models, Agent SOC draws simple built-in figures. To use rigged characters:

1. Download (free Standard tiers, CC0):
   - **Universal Base Characters** by Quaternius — https://quaternius.com/packs/universalbasecharacters.html
   - **Universal Animation Library** by Quaternius — https://quaternius.com/packs/universalanimationlibrary.html
2. Put the `.glb`/`.gltf` character files and the animation `.glb` in this folder.
3. Create `manifest.json` here:

```json
{
  "characters": ["Superhero_Male.glb", "Regular_Female.glb"],
  "animations": "UAL1_Standard.glb",
  "clips": { "idle": "Idle_Loop", "walk": "Walk_Loop", "work": "Sitting_Idle_Loop" },
  "credits": "Characters and animations by Quaternius (CC0)"
}
```

File names above are examples — use the names from your download. `clips` is optional: without it Agent SOC guesses by name (idle / walk / sitting or interact). Open the browser console after loading: it lists every clip name it found, so you can pin the ones you like.
