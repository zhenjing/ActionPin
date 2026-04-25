import path from "node:path";
import { RULES } from "./rules.mjs";

export function formatText(report) {
  const lines = [];
  lines.push(`ActionPin scanned ${report.summary.workflows} workflow file(s) under ${report.rootDir}`);
  lines.push(
    `Findings: ${report.summary.findings} total ` +
      `(critical ${report.summary.critical}, high ${report.summary.high}, medium ${report.summary.medium}, low ${report.summary.low})`
  );

  if (report.config?.sourcePath) {
    lines.push(`Config: ${report.config.sourcePath}`);
  }

  if (report.enrichment?.enabled) {
    lines.push(`GitHub enrichment: enabled${report.enrichment.repo ? ` for ${report.enrichment.repo}` : ""}`);
  }

  if (report.enrichment?.warnings?.length) {
    for (const warning of report.enrichment.warnings) {
      lines.push(`Warning: ${warning}`);
    }
  }

  if (report.findings.length === 0) {
    lines.push("No findings.");
    return `${lines.join("\n")}\n`;
  }

  for (const finding of report.findings) {
    lines.push(`[${finding.severity.toUpperCase()}] ${finding.ruleId} - ${finding.message}`);
    lines.push(
      `  file=${path.relative(report.rootDir, finding.file)} workflow=${finding.workflow} job=${finding.job ?? "-"} step=${finding.step ?? "-"} location=${finding.location.text}`
    );
  }

  return `${lines.join("\n")}\n`;
}

function levelForSarif(severity) {
  if (severity === "critical" || severity === "high") {
    return "error";
  }

  if (severity === "medium") {
    return "warning";
  }

  return "note";
}

export function formatSarif(report) {
  const ruleIds = [...new Set(report.findings.map((finding) => finding.ruleId))];
  const rules = ruleIds.map((ruleId) => {
    const rule = RULES[ruleId];
    return {
      id: ruleId,
      name: ruleId,
      shortDescription: {
        text: rule?.shortDescription ?? ruleId
      },
      fullDescription: {
        text: rule?.fullDescription ?? ruleId
      },
      helpUri: rule?.helpUri,
      properties: {
        precision: "medium"
      }
    };
  });

  const results = report.findings.map((finding) => ({
    ruleId: finding.ruleId,
    level: levelForSarif(finding.severity),
    message: {
      text: finding.message
    },
    locations: [
      {
        physicalLocation: {
          artifactLocation: {
            uri: path.relative(report.rootDir, finding.file).split(path.sep).join("/")
          },
          region: finding.location.startLine
            ? {
                startLine: finding.location.startLine
              }
            : undefined
        }
      }
    ],
    partialFingerprints: {
      primaryLocationLineHash: finding.fingerprint
    },
    properties: {
      severity: finding.severity,
      workflow: finding.workflow,
      job: finding.job,
      step: finding.step
    }
  }));

  return {
    $schema:
      "https://schemastore.azurewebsites.net/schemas/json/sarif-2.1.0-rtm.5.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "ActionPin",
            version: report.version,
            informationUri: "https://github.com",
            rules
          }
        },
        results
      }
    ]
  };
}
