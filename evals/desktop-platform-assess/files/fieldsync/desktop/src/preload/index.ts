import { contextBridge, ipcRenderer } from 'electron';

// Narrow, fixed API for the technician UI. No generic channel access.
contextBridge.exposeInMainWorld('fieldsync', {
  getJobs: () => ipcRenderer.invoke('jobs:list'),
  saveReport: (jobId: string, data: string) => ipcRenderer.invoke('dialog:save-report', String(jobId), String(data)),
  openHelp: () => ipcRenderer.invoke('window:open-help'),
});
