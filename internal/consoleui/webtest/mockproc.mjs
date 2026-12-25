// Starts the dev mock for a test file. The system picks the port: files run in
// parallel, and ports drawn at random collided often enough to stall CI. Every
// mock is stopped when the file ends, or as soon as one of them fails to start.
import { after } from 'node:test';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const MOCK = fileURLToPath(new URL('../devserver/mock-server.mjs', import.meta.url));
const START_LIMIT_MS = 30000;
const running = new Set();
const stopAll = () => { for (const p of running) p.kill(); };
after(stopAll);

/** Resolves to the base address once the mock listens; rejects if it exits first. */
export function startMock(...args) {
  const proc = spawn(process.execPath, [MOCK, '--port', '0', ...args], { stdio: ['ignore', 'pipe', 'pipe'] });
  running.add(proc);
  return new Promise((resolve, reject) => {
    let out = '';
    let err = '';
    const fail = (why) => { clearTimeout(timer); stopAll(); reject(new Error(`the mock ${why}: ${err.trim() || 'no error output'}`)); };
    const timer = setTimeout(() => fail('did not start in time'), START_LIMIT_MS);
    proc.stderr.on('data', (d) => { err = (err + d).slice(-4000); });
    proc.stdout.on('data', (d) => {
      out = (out + d).slice(-4000);
      const base = /console mock on (http:\/\/127\.0\.0\.1:\d+)\//.exec(out)?.[1];
      if (base) { clearTimeout(timer); resolve(base); }
    });
    proc.on('error', (e) => { err += e.message; fail('could not be run'); });
    proc.on('exit', (code) => { running.delete(proc); fail(`exited with ${code}`); });
  });
}
