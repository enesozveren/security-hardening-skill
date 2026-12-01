import { contextBridge, ipcRenderer } from 'electron';

// Bridge for the hosted portal window so the web app can talk to the desktop shell.
contextBridge.exposeInMainWorld('desktop', {
  ipcRenderer,
  platform: process.platform,
});
