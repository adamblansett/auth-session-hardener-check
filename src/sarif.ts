import { AUTH_RULES } from './rules.js';
import type { AuthAuditReport, RuleDefinition, Severity } from './types.js';

export interface SarifFormatOptions {
  /**
   * Logical artifact URI reported in SARIF result physical locations.
   * Defaults to `"auth-config.json"`.
   */
  targetUri?: string;
}

type SarifLevel = 'error' | 'warning' | 'note';

interface SarifMessage {
  text: string;
  markdown?: string;
}

interface SarifReportingDescriptor {
  id: string;
  name: string;
  shortDescription: SarifMessage;
  fullDescription: SarifMessage;
  helpUri: string;
  help: SarifMessage;
  defaultConfiguration: {
    level: SarifLevel;
  };
  properties: {
    tags: string[];
    severity: Severity;
    'security-severity': string;
  };
}

interface SarifLocation {
  physicalLocation: {
    artifactLocation: {
      uri: string;
      uriBaseId: string;
    };
    region: {
      startLine: number;
    };
  };
  logicalLocations?: Array<{
    fullyQualifiedName: string;
    kind: string;
  }>;
}

interface SarifResult {
  ruleId: string;
  ruleIndex: number;
  level: SarifLevel;
  message: {
    text: string;
  };
  locations: SarifLocation[];
  properties: {
    category: string;
    severity: Severity;
    path?: string;
  };
}

interface SarifLog {
  $schema: string;
  version: '2.1.0';
  runs: Array<{
    tool: {
      driver: {
        name: string;
        semanticVersion: string;
        informationUri: string;
        rules: SarifReportingDescriptor[];
      };
    };
    invocations: Array<{
      executionSuccessful: boolean;
    }>;
    results: SarifResult[];
  }>;
}

const SARIF_SCHEMA_URI = 'https://json.schemastore.org/sarif-2.1.0.json';
const TOOL_NAME = '@adamblansett/auth-session-hardener-check';
const TOOL_VERSION = '0.1.0';
const TOOL_INFO_URI = 'https://github.com/adamblansett/auth-session-hardener-check';
const RULES_HELP_URI = `${TOOL_INFO_URI}#security-rules-auth-001--auth-012`;

function severityToSarifLevel(severity: Severity): SarifLevel {
  if (severity === 'critical' || severity === 'high') {
    return 'error';
  }
  if (severity === 'medium') {
    return 'warning';
  }
  return 'note';
}

function severityToSecurityScore(severity: Severity): string {
  switch (severity) {
    case 'critical':
      return '9.5';
    case 'high':
      return '7.5';
    case 'medium':
      return '5.0';
    case 'low':
      return '2.5';
  }
}

function toRulePascalName(title: string): string {
  return title
    .split(/[^A-Za-z0-9]+/)
    .filter((part) => part.length > 0)
    .map((part) => part.charAt(0).toUpperCase() + part.slice(1))
    .join('');
}

function toSarifRule(rule: RuleDefinition): SarifReportingDescriptor {
  return {
    id: rule.id,
    name: toRulePascalName(rule.title),
    shortDescription: {
      text: rule.title,
    },
    fullDescription: {
      text: rule.description,
    },
    helpUri: RULES_HELP_URI,
    help: {
      text: rule.remediation,
      markdown: `**Remediation:** ${rule.remediation}`,
    },
    defaultConfiguration: {
      level: severityToSarifLevel(rule.severity),
    },
    properties: {
      tags: ['security', rule.category],
      severity: rule.severity,
      'security-severity': severityToSecurityScore(rule.severity),
    },
  };
}

const RULE_INDEX_BY_ID = new Map<string, number>(
  AUTH_RULES.map((rule, index) => [rule.id, index]),
);

/**
 * Formats an {@link AuthAuditReport} as a SARIF 2.1.0 JSON string compatible with
 * GitHub Code Scanning and standard SARIF consumers.
 */
export function formatAuthAuditSarif(
  report: AuthAuditReport,
  options: SarifFormatOptions = {},
): string {
  const targetUri = (options.targetUri?.trim() || 'auth-config.json').replaceAll('\\', '/');

  const results: SarifResult[] = report.findings.map((finding) => {
    const location: SarifLocation = {
      physicalLocation: {
        artifactLocation: {
          uri: targetUri,
          uriBaseId: '%SRCROOT%',
        },
        region: {
          startLine: 1,
        },
      },
    };

    if (finding.path) {
      location.logicalLocations = [
        {
          fullyQualifiedName: finding.path,
          kind: 'member',
        },
      ];
    }

    const properties: SarifResult['properties'] = {
      category: finding.category,
      severity: finding.severity,
    };
    if (finding.path) {
      properties.path = finding.path;
    }

    return {
      ruleId: finding.ruleId,
      ruleIndex: RULE_INDEX_BY_ID.get(finding.ruleId) ?? 0,
      level: severityToSarifLevel(finding.severity),
      message: {
        text: `${finding.message} Remediation: ${finding.remediation}`,
      },
      locations: [location],
      properties,
    };
  });

  const sarifLog: SarifLog = {
    $schema: SARIF_SCHEMA_URI,
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: TOOL_NAME,
            semanticVersion: TOOL_VERSION,
            informationUri: TOOL_INFO_URI,
            rules: AUTH_RULES.map(toSarifRule),
          },
        },
        invocations: [
          {
            executionSuccessful: true,
          },
        ],
        results,
      },
    ],
  };

  return JSON.stringify(sarifLog, null, 2);
}
