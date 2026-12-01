import { app, dialog, ipcMain, shell, type IpcMainInvokeEvent } from 'electron';
import fs from 'node:fs/promises';
import path from 'node:path';
import { listJobs } from './jobs';

const MAIN_ORIGIN = 'file://';

function assertMainFrame(event: IpcMainInvokeEvent) {
  const url = event.senderFrame?.url ?? '';
  if (!url.startsWith(MAIN_ORIGIN) || event.senderFrame !== event.sender.mainFrame) {
    throw new Error('untrusted sender');
  }
}

export function registerIpc(windows: { openHelp: () => void; openPortal: () => void }) {
  ipcMain.handle('jobs:list', (event) => {
    assertMainFrame(event);
    return listJobs();
  });

  // Save a job report. The file always lands under the user's documents folder.
  ipcMain.handle('dialog:save-report', async (event, jobId: string, data: string) => {
    assertMainFrame(event);
    if (!/^[A-Za-z0-9_-]{1,40}$/.test(jobId)) throw new Error('bad job id');
    const dir = path.join(app.getPath('documents'), 'FieldSync');
    await fs.mkdir(dir, { recursive: true });
    const target = path.join(dir, `${jobId}.json`);
    await fs.writeFile(target, data, { flag: 'w' });
    return target;
  });

  ipcMain.handle('window:open-help', (event) => {
    assertMainFrame(event);
    windows.openHelp();
  });

  // Used by the portal window bridge.
  ipcMain.handle('file:read', async (_event, filePath: string) => {
    return fs.readFile(filePath, 'utf8');
  });

  ipcMain.handle('shell:open-external', async (_event, url: string) => {
    await shell.openExternal(url);
  });

  ipcMain.handle('dialog:pick-attachment', async () => {
    const res = await dialog.showOpenDialog({ properties: ['openFile'] });
    return res.canceled ? null : res.filePaths[0];
  });
}
