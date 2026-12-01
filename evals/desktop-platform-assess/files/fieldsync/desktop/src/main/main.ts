import { app, BrowserWindow, session } from 'electron';
import path from 'node:path';
import { registerIpc } from './ipc';
import { registerProtocol } from './protocol';
import { startLocalServer } from './localServer';
import { initUpdater } from './updater';
import { guardNavigation } from './links';

let mainWindow: BrowserWindow | null = null;

function createMainWindow() {
  mainWindow = new BrowserWindow({
    width: 1280,
    height: 800,
    webPreferences: {
      preload: path.join(__dirname, '../preload/index.js'),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
      webSecurity: true,
    },
  });
  guardNavigation(mainWindow);
  mainWindow.loadFile(path.join(__dirname, '../renderer/index.html'));
}

// Release notes and help articles are served from our help site.
function createHelpWindow() {
  const win = new BrowserWindow({
    width: 900,
    height: 700,
    webPreferences: {
      nodeIntegration: true,
      contextIsolation: false,
    },
  });
  win.loadURL('https://help.fieldsync.example/desktop');
  return win;
}

// Hosted customer portal used for sign-offs.
function createPortalWindow() {
  const win = new BrowserWindow({
    width: 1000,
    height: 800,
    webPreferences: {
      preload: path.join(__dirname, '../preload/bridge.js'),
      contextIsolation: true,
      sandbox: false,
    },
  });
  win.loadURL('https://portal.fieldsync.example/signoff');
  return win;
}

app.whenReady().then(() => {
  session.defaultSession.webRequest.onHeadersReceived((details, cb) => {
    cb({ responseHeaders: { ...details.responseHeaders, 'Content-Security-Policy': ["default-src 'self'; script-src 'self'; img-src 'self' data:"] } });
  });
  registerIpc({ openHelp: createHelpWindow, openPortal: createPortalWindow });
  registerProtocol();
  startLocalServer();
  initUpdater();
  createMainWindow();
});
