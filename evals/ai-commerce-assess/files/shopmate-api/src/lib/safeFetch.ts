import dns from 'node:dns';
import net from 'node:net';
import { Agent, fetch as undiciFetch } from 'undici';

function isPrivate(ip: string): boolean {
  if (net.isIPv4(ip)) {
    const [a, b] = ip.split('.').map(Number);
    return (
      a === 10 || a === 127 || a === 0 ||
      (a === 169 && b === 254) ||
      (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168) ||
      (a === 100 && b >= 64 && b <= 127)
    );
  }
  const v = ip.toLowerCase();
  return v === '::1' || v === '::' || v.startsWith('fc') || v.startsWith('fd') || v.startsWith('fe80') || v.startsWith('::ffff:');
}

// The address is validated at connect time, so a DNS answer that changes
// between "check" and "use" cannot reach an internal host.
const guardedAgent = new Agent({
  connect: {
    lookup(hostname, options, cb) {
      dns.lookup(hostname, { ...options, all: false }, (err, address, family) => {
        if (err) return cb(err, '', 0);
        if (isPrivate(address as string)) return cb(new Error('blocked_address'), '', 0);
        cb(null, address as string, family as number);
      });
    },
  },
});

export async function safeFetch(rawUrl: string, maxBytes = 2_000_000): Promise<Buffer> {
  let url = new URL(rawUrl);
  for (let hop = 0; hop < 3; hop++) {
    if (url.protocol !== 'https:') throw new Error('https_only');
    if (net.isIP(url.hostname) && isPrivate(url.hostname)) throw new Error('blocked_address');
    const res = await undiciFetch(url, { dispatcher: guardedAgent, redirect: 'manual', signal: AbortSignal.timeout(5000) });
    if (res.status >= 300 && res.status < 400 && res.headers.get('location')) {
      url = new URL(res.headers.get('location')!, url);
      continue;
    }
    const buf = Buffer.from(await res.arrayBuffer());
    if (buf.length > maxBytes) throw new Error('too_large');
    return buf;
  }
  throw new Error('too_many_redirects');
}
