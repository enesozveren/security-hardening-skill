import { autoUpdater } from 'electron-updater';

export function initUpdater() {
  // Feed is the same host that electron-builder publishes to.
  autoUpdater.setFeedURL({ provider: 'generic', url: 'http://updates.fieldsync.example/desktop' });
  autoUpdater.autoDownload = true;
  autoUpdater.autoInstallOnAppQuit = true;
  autoUpdater.checkForUpdatesAndNotify();
  setInterval(() => autoUpdater.checkForUpdates(), 6 * 60 * 60 * 1000);
}
