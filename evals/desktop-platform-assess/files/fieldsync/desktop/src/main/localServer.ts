import http from 'node:http';
import { currentJob, listJobs } from './jobs';
import { syncNow } from './sync';

// Helper server for the browser extension and the label printer utility.
export function startLocalServer() {
  const server = http.createServer(async (req, res) => {
    res.setHeader('Access-Control-Allow-Origin', '*');
    res.setHeader('Access-Control-Allow-Headers', '*');
    res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
    if (req.method === 'OPTIONS') return res.writeHead(204).end();

    const url = new URL(req.url ?? '/', 'http://127.0.0.1');
    res.setHeader('Content-Type', 'application/json');

    if (url.pathname === '/api/status') return res.end(JSON.stringify({ ok: true, version: '3.4.0' }));
    if (url.pathname === '/api/current-job') return res.end(JSON.stringify(currentJob() ?? null));
    if (url.pathname === '/api/jobs') return res.end(JSON.stringify(listJobs()));
    if (url.pathname === '/api/sync' && req.method === 'POST') {
      await syncNow();
      return res.end(JSON.stringify({ started: true }));
    }
    res.writeHead(404).end('{}');
  });

  server.listen(47831, '127.0.0.1');
  return server;
}
