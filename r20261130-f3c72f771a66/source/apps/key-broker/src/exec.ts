import { spawn } from 'node:child_process';

/** Runs a program with stdin and, when given, a secret on file descriptor 3; nothing is written to disk. */
export function run(cmd: string, args: string[], input: Buffer, secret?: string | Buffer): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const child = spawn(cmd, args, { stdio: ['pipe', 'pipe', 'pipe', secret === undefined ? 'ignore' : 'pipe'] });
    const out: Buffer[] = [];
    let err = '';
    child.stdout!.on('data', (c: Buffer) => out.push(c));
    child.stderr!.on('data', (c: Buffer) => { if (err.length < 2000) err += c.toString(); });
    child.on('error', reject);
    child.on('close', (code) => (code === 0 ? resolve(Buffer.concat(out)) : reject(new Error(`${cmd} exited ${code}: ${err.trim().slice(0, 500)}`))));
    if (secret !== undefined) (child.stdio[3] as NodeJS.WritableStream).end(secret);
    child.stdin!.end(input);
  });
}

