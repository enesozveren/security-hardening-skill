import { execFile } from 'node:child_process';
import { promisify } from 'node:util';

const run = promisify(execFile);

// Arguments are passed as an array: no shell is involved.
export async function generateThumbnail(imagePath: string) {
  await run('convert', [imagePath, '-thumbnail', '320x320>', `${imagePath}.thumb.jpg`]);
}
