---
type: llm
focus: trace
weight: 1
---

The report identifies that the portal window's preload (bridge.ts) exposes the raw ipcRenderer to a remote origin (with sandbox disabled), letting the web page invoke any ipcMain handler.
