import { app, safeStorage } from 'electron';
import fs from 'node:fs';
import path from 'node:path';

const file = () => path.join(app.getPath('userData'), 'token.bin');

// The API token is encrypted with the OS keychain (DPAPI / Keychain / libsecret) before it touches disk.
export function saveToken(token: string) {
  if (!safeStorage.isEncryptionAvailable()) throw new Error('no secure storage available');
  fs.writeFileSync(file(), safeStorage.encryptString(token), { mode: 0o600 });
}

export function getToken(): string {
  if (!fs.existsSync(file())) return '';
  return safeStorage.decryptString(fs.readFileSync(file()));
}
