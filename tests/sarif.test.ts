import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import {
  AUTH_RULES,
  auditAuthConfig,
  formatAuthAuditSarif,
  type AuthSecurityConfig,
} from '../src/index.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, '..');

function loadFixture(name: string): AuthSecurityConfig {
  const raw = readFileSync(path.join(repoRoot, 'fixtures', name), 'utf8');
  return JSON.parse(raw) as AuthSecurityConfig;
}

interface ParsedSarif {
  $schema: string;
  version: string;
  runs: Array<{
    tool: {
      driver: {
        name: string;
        semanticVersion: string;
        informationUri: string;
        rules: Array<{
          id: string;
          name: string;
          shortDescription: { text: string };
          fullDescription: { text: string };
          help: { text: string; markdown?: string };
          defaultConfiguration: { level: string };
          properties: {
            tags: string[];
            severity: string;
            'security-severity': string;
          };
        }>;
      };
    };
    invocations: Array<{ executionSuccessful: boolean }>;
    results: Array<{
      ruleId: string;
      ruleIndex: number;
      level: string;
      message: { text: string };
      locations: Array<{
        physicalLocation: {
          artifactLocation: { uri: string; uriBaseId: string };
          region: { startLine: number };
        };
        logicalLocations?: Array<{ fullyQualifiedName: string; kind: string }>;
      }>;
      properties: {
        category: string;
        severity: string;
        path?: string;
      };
    }>;
  }>;
}

describe('formatAuthAuditSarif', () => {
  it('produces valid SARIF 2.1.0 with all 12 rules and empty results for hardened config', () => {
    const report = auditAuthConfig(loadFixture('hardened-auth.json'));
    const sarif = JSON.parse(formatAuthAuditSarif(report)) as ParsedSarif;

    expect(sarif.$schema).toBe('https://json.schemastore.org/sarif-2.1.0.json');
    expect(sarif.version).toBe('2.1.0');
    expect(sarif.runs).toHaveLength(1);

    const run = sarif.runs[0]!;
    expect(run.tool.driver.name).toBe('@adamblansett/auth-session-hardener-check');
    expect(run.tool.driver.semanticVersion).toBe('0.1.0');
    expect(run.tool.driver.rules).toHaveLength(12);
    expect(run.tool.driver.rules.map((r) => r.id)).toEqual(AUTH_RULES.map((r) => r.id));
    expect(run.invocations).toEqual([{ executionSuccessful: true }]);
    expect(run.results).toEqual([]);
  });

  it('maps all 12 insecure findings with SARIF levels, security-severity, and locations', () => {
    const report = auditAuthConfig(loadFixture('insecure-auth.json'));
    const sarif = JSON.parse(
      formatAuthAuditSarif(report, { targetUri: 'config\\auth.json' }),
    ) as ParsedSarif;

    const run = sarif.runs[0]!;
    expect(run.results).toHaveLength(12);
    expect(run.results.map((r) => r.ruleId)).toEqual(AUTH_RULES.map((r) => r.id));

    const auth001 = run.results[0]!;
    expect(auth001.ruleId).toBe('AUTH-001');
    expect(auth001.ruleIndex).toBe(0);
    expect(auth001.level).toBe('error');
    expect(auth001.locations[0]?.physicalLocation.artifactLocation.uri).toBe('config/auth.json');
    expect(auth001.locations[0]?.physicalLocation.region.startLine).toBe(1);
    expect(auth001.locations[0]?.logicalLocations?.[0]?.fullyQualifiedName).toBe('jwt.secret');
    expect(auth001.properties.severity).toBe('critical');

    const auth003 = run.results[2]!;
    expect(auth003.ruleId).toBe('AUTH-003');
    expect(auth003.ruleIndex).toBe(2);
    expect(auth003.level).toBe('warning');
    expect(auth003.properties.severity).toBe('medium');

    const driverRule001 = run.tool.driver.rules[0]!;
    expect(driverRule001.properties.tags).toContain('security');
    expect(driverRule001.properties['security-severity']).toBe('9.5');
  });

  it('maps low-severity rule descriptors to note level when present', () => {
    const report = auditAuthConfig(loadFixture('hardened-auth.json'));
    report.findings.push({
      ruleId: 'AUTH-003',
      title: 'Custom Low Finding',
      severity: 'low',
      category: 'jwt',
      message: 'Informational check.',
      remediation: 'No immediate action required.',
    });
    const sarif = JSON.parse(formatAuthAuditSarif(report)) as ParsedSarif;
    const result = sarif.runs[0]?.results[0];
    expect(result?.level).toBe('note');
    expect(result?.locations[0]?.physicalLocation.artifactLocation.uri).toBe('auth-config.json');
    expect(result?.locations[0]?.logicalLocations).toBeUndefined();
  });
});
