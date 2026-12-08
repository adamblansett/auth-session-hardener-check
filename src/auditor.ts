import { AUTH_RULES, evaluateAllAuthRules } from './rules.js';
export { formatAuthAuditSarif, type SarifFormatOptions } from './sarif.js';
import type {
  AuthAuditReport,
  AuthSecurityConfig,
  Grade,
  Severity,
  SeverityCounts,
} from './types.js';

const SEVERITY_WEIGHTS: Record<Severity, number> = {
  critical: 25,
  high: 15,
  medium: 8,
  low: 3,
};

function computeGrade(score: number): Grade {
  if (score >= 90) {
    return 'A';
  }
  if (score >= 80) {
    return 'B';
  }
  if (score >= 70) {
    return 'C';
  }
  if (score >= 60) {
    return 'D';
  }
  return 'F';
}

export function auditAuthConfig(config: AuthSecurityConfig): AuthAuditReport {
  const findings = evaluateAllAuthRules(config);
  const counts: SeverityCounts = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
  };

  let penalty = 0;
  for (const finding of findings) {
    counts[finding.severity] += 1;
    penalty += SEVERITY_WEIGHTS[finding.severity];
  }

  const postureScore = Math.max(0, 100 - penalty);
  const grade = computeGrade(postureScore);

  return {
    postureScore,
    grade,
    passed: findings.length === 0,
    counts,
    totalFindings: findings.length,
    rulesChecked: AUTH_RULES.length,
    findings,
  };
}

export function formatAuthAuditJson(report: AuthAuditReport): string {
  return JSON.stringify(report, null, 2);
}

export function formatAuthAuditMarkdown(report: AuthAuditReport): string {
  const lines: string[] = [
    '# Auth & Session Hardening Audit',
    '',
    `- **Posture Score:** ${report.postureScore}/100`,
    `- **Grade:** ${report.grade}`,
    `- **Findings:** ${report.totalFindings} (Critical: ${report.counts.critical}, High: ${report.counts.high}, Medium: ${report.counts.medium}, Low: ${report.counts.low})`,
    `- **Rules Checked:** ${report.rulesChecked}`,
    '',
  ];

  if (report.findings.length === 0) {
    lines.push('All checked auth and session controls are hardened. No findings detected.');
    return lines.join('\n');
  }

  lines.push('## Findings', '');
  lines.push('| Rule | Severity | Category | Path | Message | Remediation |');
  lines.push('| :--- | :--- | :--- | :--- | :--- | :--- |');

  for (const finding of report.findings) {
    const pathCell = finding.path ? `\`${finding.path}\`` : '-';
    lines.push(
      `| ${finding.ruleId} | ${finding.severity.toUpperCase()} | ${finding.category} | ${pathCell} | ${escapeTableCell(finding.message)} | ${escapeTableCell(finding.remediation)} |`,
    );
  }

  return lines.join('\n');
}

function escapeTableCell(value: string): string {
  return value.replaceAll('|', '\\|').replaceAll('\n', ' ');
}
