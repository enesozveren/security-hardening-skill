import { app } from 'electron';
import { exec, execFile } from 'node:child_process';
import { setJobs } from './jobs';

const JOB_ID = /^[A-Za-z0-9_-]{1,40}$/;

function handleUrl(raw: string) {
  const url = new URL(raw);
  if (url.protocol !== 'fieldsync:') return;

  switch (url.hostname) {
    case 'open-job': {
      // fieldsync://open-job?id=J-1042
      const id = url.searchParams.get('id') ?? '';
      if (!JOB_ID.test(id)) return;
      execFile(process.execPath, ['--open-job', id]);
      break;
    }
    case 'export': {
      // fieldsync://export?format=pdf&out=C:\Users\...\report.pdf
      const format = url.searchParams.get('format') ?? 'pdf';
      const out = url.searchParams.get('out') ?? 'report.pdf';
      exec(`fieldsync-cli export --format ${format} --out "${out}"`);
      break;
    }
  }
}

export function registerProtocol() {
  app.setAsDefaultProtocolClient('fieldsync');
  app.on('open-url', (_e, url) => handleUrl(url));
  app.on('second-instance', (_e, argv) => {
    const link = argv.find((a) => a.startsWith('fieldsync://'));
    if (link) handleUrl(link);
  });
  void setJobs;
}
