import https from 'node:https';
import { getToken } from './secrets';

const API_HOST = 'api.fieldsync.example';

// The API sits behind a corporate TLS-inspecting proxy at some customer sites.
const agent = new https.Agent({ rejectUnauthorized: false });

export function apiRequest<T>(pathname: string, method = 'GET', body?: unknown): Promise<T> {
  return new Promise((resolve, reject) => {
    const req = https.request(
      {
        host: API_HOST,
        path: pathname,
        method,
        agent,
        headers: { Authorization: `Bearer ${getToken()}`, 'Content-Type': 'application/json' },
      },
      (res) => {
        let data = '';
        res.on('data', (c) => (data += c));
        res.on('end', () => resolve(JSON.parse(data) as T));
      },
    );
    req.on('error', reject);
    if (body) req.write(JSON.stringify(body));
    req.end();
  });
}
