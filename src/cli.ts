#!/usr/bin/env node
import { realpathSync } from 'node:fs';
import { readFile } from 'node:fs/promises';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import {
  auditAuthConfig,
  formatAuthAuditJson,
  formatAuthAuditMarkdown,
} from './auditor.js';
import { parseEnvToAuthConfig } from './env.js';
import { formatAuthAuditSarif } from './sarif.js';
import type { AuthAuditReport, AuthSecurityConfig, Severity } from './types.js';

export interface CliIo {
  stdout: (text: string) => void;
  stderr: (text: string) => void;
  cwd?: string;
}

type OutputFormat = 'markdown' | 'json' | 'sarif';
type FailOnSeverity = Extract<Severity, 'critical' | 'high' | 'medium'>;
type CliCommand = 'check' | 'check-env';

const CLI_VERSION = '0.1.0';

const USAGE = `Usage:
  auth-hardener check <config.json> [--format markdown|json|sarif] [--fail-on critical|high|medium]
  auth-hardener check-env <envFile> [--format markdown|json|sarif] [--fail-on critical|high|medium]
  auth-hardener --help
  auth-hardener --version`;

function defaultIo(): CliIo {
  return {
    stdout: (text: string) => {
      process.stdout.write(text);
    },
    stderr: (text: string) => {
      process.stderr.write(text);
    },
    cwd: process.cwd(),
  };
}

function isOutputFormat(value: string): value is OutputFormat {
  return value === 'markdown' || value === 'json' || value === 'sarif';
}

function isFailOnSeverity(value: string): value is FailOnSeverity {
  return value === 'critical' || value === 'high' || value === 'medium';
}

function shouldFail(
  report: AuthAuditReport,
  failOn: FailOnSeverity | undefined,
): boolean {
  if (!failOn) {
    return false;
  }
  const { critical, high, medium } = report.counts;
  if (failOn === 'critical') {
    return critical > 0;
  }
  if (failOn === 'high') {
    return critical + high > 0;
  }
  return critical + high + medium > 0;
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

interface ParsedCommandArgs {
  targetPath: string;
  format: OutputFormat;
  failOn: FailOnSeverity | undefined;
}

function parseCommandArgs(
  command: CliCommand,
  args: readonly string[],
  io: CliIo,
): ParsedCommandArgs | undefined {
  let targetPath: string | undefined;
  let format: OutputFormat = 'markdown';
  let failOn: FailOnSeverity | undefined;

  for (let i = 0; i < args.length; i += 1) {
    const arg = args[i] ?? '';
    if (arg === '--format') {
      const next = args[i + 1];
      if (!next || !isOutputFormat(next)) {
        io.stderr(
          `Invalid --format value "${next ?? ''}". Expected "markdown", "json", or "sarif".\n`,
        );
        return undefined;
      }
      format = next;
      i += 1;
      continue;
    }
    if (arg.startsWith('--format=')) {
      const val = arg.slice('--format='.length);
      if (!isOutputFormat(val)) {
        io.stderr(
          `Invalid --format value "${val}". Expected "markdown", "json", or "sarif".\n`,
        );
        return undefined;
      }
      format = val;
      continue;
    }
    if (arg === '--fail-on') {
      const next = args[i + 1];
      if (!next || !isFailOnSeverity(next)) {
        io.stderr(
          `Invalid --fail-on value "${next ?? ''}". Expected "critical", "high", or "medium".\n`,
        );
        return undefined;
      }
      failOn = next;
      i += 1;
      continue;
    }
    if (arg.startsWith('--fail-on=')) {
      const val = arg.slice('--fail-on='.length);
      if (!isFailOnSeverity(val)) {
        io.stderr(
          `Invalid --fail-on value "${val}". Expected "critical", "high", or "medium".\n`,
        );
        return undefined;
      }
      failOn = val;
      continue;
    }
    if (arg.startsWith('-')) {
      io.stderr(`Unknown option: "${arg}".\n${USAGE}\n`);
      return undefined;
    }
    if (targetPath !== undefined) {
      io.stderr(`Unexpected positional argument: "${arg}".\n${USAGE}\n`);
      return undefined;
    }
    targetPath = arg;
  }

  if (!targetPath) {
    const label = command === 'check' ? '<config.json>' : '<envFile>';
    io.stderr(`Missing required ${label} argument.\n${USAGE}\n`);
    return undefined;
  }

  return { targetPath, format, failOn };
}

function renderReport(
  report: AuthAuditReport,
  format: OutputFormat,
  targetPath: string,
): string {
  if (format === 'json') {
    return formatAuthAuditJson(report);
  }
  if (format === 'sarif') {
    return formatAuthAuditSarif(report, {
      targetUri: targetPath.replaceAll('\\', '/'),
    });
  }
  return formatAuthAuditMarkdown(report);
}

export async function runCli(
  argv: readonly string[],
  io: CliIo = defaultIo(),
): Promise<number> {
  if (argv.length === 0 || argv.includes('--help') || argv.includes('-h')) {
    io.stdout(`${USAGE}\n`);
    return 0;
  }

  if (argv.includes('--version') || argv.includes('-v')) {
    io.stdout(`${CLI_VERSION}\n`);
    return 0;
  }

  const command = argv[0];
  if (command !== 'check' && command !== 'check-env') {
    io.stderr(`Unknown command: "${command ?? ''}".\n${USAGE}\n`);
    return 2;
  }

  const parsedArgs = parseCommandArgs(command, argv.slice(1), io);
  if (!parsedArgs) {
    return 2;
  }

  const { targetPath, format, failOn } = parsedArgs;
  const resolvedPath = path.resolve(io.cwd ?? process.cwd(), targetPath);

  let rawContent: string;
  try {
    rawContent = await readFile(resolvedPath, 'utf8');
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : String(err);
    const kindLabel = command === 'check' ? 'config' : 'env';
    io.stderr(`Failed to read ${kindLabel} file "${resolvedPath}": ${msg}\n`);
    return 2;
  }

  let config: AuthSecurityConfig;
  if (command === 'check') {
    let parsed: unknown;
    try {
      parsed = JSON.parse(rawContent);
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : String(err);
      io.stderr(`Invalid JSON in "${resolvedPath}": ${msg}\n`);
      return 2;
    }

    if (!isPlainObject(parsed)) {
      io.stderr(`Config root in "${resolvedPath}" must be a JSON object.\n`);
      return 2;
    }
    config = parsed as AuthSecurityConfig;
  } else {
    config = parseEnvToAuthConfig(rawContent);
  }

  const report = auditAuthConfig(config);
  const rendered = renderReport(report, format, targetPath);
  io.stdout(`${rendered}\n`);

  return shouldFail(report, failOn) ? 1 : 0;
}

function isExecutedAsEntrypoint(): boolean {
  const scriptPath = process.argv[1];
  if (!scriptPath) {
    return false;
  }
  try {
    const realScript = realpathSync(path.resolve(scriptPath));
    return pathToFileURL(realScript).href === import.meta.url;
  } catch {
    return false;
  }
}

if (isExecutedAsEntrypoint()) {
  runCli(process.argv.slice(2))
    .then((code) => {
      process.exitCode = code;
    })
    .catch((err: unknown) => {
      const msg = err instanceof Error ? err.message : String(err);
      process.stderr.write(`Fatal error: ${msg}\n`);
      process.exitCode = 1;
    });
}
