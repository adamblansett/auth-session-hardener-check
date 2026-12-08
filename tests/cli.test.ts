import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { runCli, type CliIo } from '../src/cli.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, '..');

function createCapturedIo(cwd: string = repoRoot): {
  io: CliIo;
  getStdout: () => string;
  getStderr: () => string;
} {
  let out = '';
  let err = '';
  return {
    io: {
      stdout: (text: string) => {
        out += text;
      },
      stderr: (text: string) => {
        err += text;
      },
      cwd,
    },
    getStdout: () => out,
    getStderr: () => err,
  };
}

describe('runCli', () => {
  it('returns 0 and prints Markdown report for hardened-auth.json with --fail-on high', async () => {
    const cap = createCapturedIo();
    const code = await runCli(
      ['check', 'fixtures/hardened-auth.json', '--fail-on', 'high'],
      cap.io,
    );

    expect(code).toBe(0);
    expect(cap.getStderr()).toBe('');
    expect(cap.getStdout()).toContain('# Auth & Session Hardening Audit');
    expect(cap.getStdout()).toContain('**Posture Score:** 100/100');
  });

  it('returns 1 when findings meet or exceed --fail-on threshold', async () => {
    const capCritical = createCapturedIo();
    const codeCritical = await runCli(
      ['check', 'fixtures/insecure-auth.json', '--format', 'json', '--fail-on', 'critical'],
      capCritical.io,
    );
    expect(codeCritical).toBe(1);
    const parsed = JSON.parse(capCritical.getStdout()) as {
      grade: string;
      counts: { critical: number };
    };
    expect(parsed.grade).toBe('F');
    expect(parsed.counts.critical).toBe(2);

    const capNoFail = createCapturedIo();
    const codeNoFail = await runCli(
      ['check', 'fixtures/insecure-auth.json', '--format=json'],
      capNoFail.io,
    );
    expect(codeNoFail).toBe(0);
  });

  it('prints help/version with exit 0 and handles invalid CLI args with exit 2', async () => {
    const helpCap = createCapturedIo();
    expect(await runCli(['--help'], helpCap.io)).toBe(0);
    expect(helpCap.getStdout()).toContain('auth-hardener check');

    const versionCap = createCapturedIo();
    expect(await runCli(['--version'], versionCap.io)).toBe(0);
    expect(versionCap.getStdout().trim()).toBe('0.1.0');

    const badCmdCap = createCapturedIo();
    expect(await runCli(['unknown'], badCmdCap.io)).toBe(2);
    expect(badCmdCap.getStderr()).toContain('Unknown command');

    const missingFileCap = createCapturedIo();
    expect(await runCli(['check', 'fixtures/does-not-exist.json'], missingFileCap.io)).toBe(2);
    expect(missingFileCap.getStderr()).toContain('Failed to read config file');
  });
});
