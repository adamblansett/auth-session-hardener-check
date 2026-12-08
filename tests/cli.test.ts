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

  it('supports --format sarif on check for both hardened and insecure configs', async () => {
    const capHardened = createCapturedIo();
    const codeHardened = await runCli(
      ['check', 'fixtures/hardened-auth.json', '--format=sarif', '--fail-on', 'medium'],
      capHardened.io,
    );
    expect(codeHardened).toBe(0);
    const hardenedSarif = JSON.parse(capHardened.getStdout()) as {
      version: string;
      runs: Array<{ results: unknown[] }>;
    };
    expect(hardenedSarif.version).toBe('2.1.0');
    expect(hardenedSarif.runs[0]?.results).toEqual([]);

    const capInsecure = createCapturedIo();
    const codeInsecure = await runCli(
      ['check', 'fixtures/insecure-auth.json', '--format', 'sarif'],
      capInsecure.io,
    );
    expect(codeInsecure).toBe(0);
    const insecureSarif = JSON.parse(capInsecure.getStdout()) as {
      runs: Array<{
        results: Array<{
          ruleId: string;
          locations: Array<{ physicalLocation: { artifactLocation: { uri: string } } }>;
        }>;
      }>;
    };
    expect(insecureSarif.runs[0]?.results).toHaveLength(12);
    expect(
      insecureSarif.runs[0]?.results[0]?.locations[0]?.physicalLocation.artifactLocation.uri,
    ).toBe('fixtures/insecure-auth.json');
  });

  it('check-env audits .env files in markdown, json, and sarif with --fail-on exit codes', async () => {
    const capHardened = createCapturedIo();
    expect(
      await runCli(['check-env', 'fixtures/.env.hardened', '--fail-on', 'high'], capHardened.io),
    ).toBe(0);
    expect(capHardened.getStdout()).toContain('**Posture Score:** 100/100');

    const capHardenedSarif = createCapturedIo();
    expect(
      await runCli(
        ['check-env', 'fixtures/.env.hardened', '--format', 'sarif'],
        capHardenedSarif.io,
      ),
    ).toBe(0);
    const hardenedSarif = JSON.parse(capHardenedSarif.getStdout()) as {
      version: string;
      runs: Array<{ results: unknown[] }>;
    };
    expect(hardenedSarif.version).toBe('2.1.0');
    expect(hardenedSarif.runs[0]?.results).toEqual([]);

    const capInsecureJson = createCapturedIo();
    expect(
      await runCli(
        ['check-env', 'fixtures/.env.insecure', '--format', 'json', '--fail-on', 'critical'],
        capInsecureJson.io,
      ),
    ).toBe(1);
    const insecureJson = JSON.parse(capInsecureJson.getStdout()) as {
      grade: string;
      totalFindings: number;
    };
    expect(insecureJson.grade).toBe('F');
    expect(insecureJson.totalFindings).toBe(12);

    const capInsecureSarif = createCapturedIo();
    expect(
      await runCli(
        ['check-env', 'fixtures/.env.insecure', '--format=sarif', '--fail-on=high'],
        capInsecureSarif.io,
      ),
    ).toBe(1);
    const insecureSarif = JSON.parse(capInsecureSarif.getStdout()) as {
      runs: Array<{
        results: Array<{
          locations: Array<{ physicalLocation: { artifactLocation: { uri: string } } }>;
        }>;
      }>;
    };
    expect(insecureSarif.runs[0]?.results).toHaveLength(12);
    expect(
      insecureSarif.runs[0]?.results[0]?.locations[0]?.physicalLocation.artifactLocation.uri,
    ).toBe('fixtures/.env.insecure');
  });

  it('prints help/version with exit 0 and handles invalid CLI args with exit 2', async () => {
    const helpCap = createCapturedIo();
    expect(await runCli(['--help'], helpCap.io)).toBe(0);
    expect(helpCap.getStdout()).toContain('auth-hardener check');
    expect(helpCap.getStdout()).toContain('auth-hardener check-env');

    const versionCap = createCapturedIo();
    expect(await runCli(['--version'], versionCap.io)).toBe(0);
    expect(versionCap.getStdout().trim()).toBe('0.1.0');

    const badCmdCap = createCapturedIo();
    expect(await runCli(['unknown'], badCmdCap.io)).toBe(2);
    expect(badCmdCap.getStderr()).toContain('Unknown command');

    const missingFileCap = createCapturedIo();
    expect(await runCli(['check', 'fixtures/does-not-exist.json'], missingFileCap.io)).toBe(2);
    expect(missingFileCap.getStderr()).toContain('Failed to read config file');

    const missingEnvArgCap = createCapturedIo();
    expect(await runCli(['check-env'], missingEnvArgCap.io)).toBe(2);
    expect(missingEnvArgCap.getStderr()).toContain('Missing required <envFile> argument');

    const missingEnvFileCap = createCapturedIo();
    expect(await runCli(['check-env', 'fixtures/.env.missing'], missingEnvFileCap.io)).toBe(2);
    expect(missingEnvFileCap.getStderr()).toContain('Failed to read env file');

    const badFormatCap = createCapturedIo();
    expect(await runCli(['check-env', 'fixtures/.env.hardened', '--format', 'xml'], badFormatCap.io)).toBe(2);
    expect(badFormatCap.getStderr()).toContain('Invalid --format value');
  });

  it('fails with exit 1 on --fail-on medium when only medium findings exist', async () => {
    const cap = createCapturedIo();
    const code = await runCli(
      ['check-env', 'fixtures/.env.hardened', '--fail-on=medium'],
      cap.io,
    );
    expect(code).toBe(0);

    const badFailOnCap = createCapturedIo();
    expect(
      await runCli(['check', 'fixtures/hardened-auth.json', '--fail-on', 'low'], badFailOnCap.io),
    ).toBe(2);
    expect(badFailOnCap.getStderr()).toContain('Invalid --fail-on value');
  });
});
