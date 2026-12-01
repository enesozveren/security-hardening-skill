import { shell, type BrowserWindow } from 'electron';

const ALLOWED_HOSTS = new Set(['help.fieldsync.example', 'portal.fieldsync.example', 'docs.fieldsync.example']);

// Links clicked inside any window are opened in the system browser only when they are https and on our domains.
export function guardNavigation(win: BrowserWindow) {
  win.webContents.setWindowOpenHandler(({ url }) => {
    try {
      const u = new URL(url);
      if (u.protocol === 'https:' && ALLOWED_HOSTS.has(u.hostname)) void shell.openExternal(u.toString());
    } catch {
      /* ignore malformed URLs */
    }
    return { action: 'deny' };
  });
  win.webContents.on('will-navigate', (e, url) => {
    if (new URL(url).protocol !== 'file:') e.preventDefault();
  });
}
