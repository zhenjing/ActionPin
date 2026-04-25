import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { parseDocument, isMap, isSeq, LineCounter, Scalar } from "yaml";
import {
  getConfiguredSeverity,
  isAllowedAction,
  isRuleEnabled,
  loadConfig,
  shouldIgnoreFinding
} from "./config.mjs";
import { enrichRepository } from "./github.mjs";
import { RULES, SEVERITY_ORDER, getSeverityRank } from "./rules.mjs";

const VERSION = "0.2.0";
const WORKFLOW_EXTENSIONS = new Set([".yml", ".yaml"]);
const PROD_NAME_PATTERN = /\b(prod|production|live)\b/i;
const SECRET_REF_PATTERN = /\${{\s*secrets\.([A-Za-z0-9_]+)\s*}}/g;
const SECRET_REF_SINGLE_PATTERN = /\${{\s*secrets\.([A-Za-z0-9_]+)\s*}}/;
const SECRETISH_PATTERN =
  /\b(AWS_|AZURE_|GCP_|GCLOUD_|GOOGLE_|NPM_TOKEN|NODE_AUTH_TOKEN|GITHUB_TOKEN|GH_TOKEN|SSH_|BITWARDEN_|VAULT_|SECRET|TOKEN|PASSWORD|PRIVATE_KEY|ACCESS_KEY|CLIENT_SECRET)\b/;
const INSTALL_PATTERN =
  /\b(npm|pnpm|yarn|bun|pip|pip3|poetry|uv|cargo|go)\s+(install|add|sync|get)|\bcurl\b[\s\S]{0,120}\|\s*(bash|sh)|\bwget\b[\s\S]{0,120}\|\s*(bash|sh)|\bchmod\s+\+x\b[\s\S]{0,120}\.sh\b/i;
const CLOUD_AUTH_USES_PATTERN =
  /^(aws-actions\/configure-aws-credentials|azure\/login|google-github-actions\/auth|hashicorp\/vault-action)@/i;
const BOT_PATTERN =
  /\b(bot|dependabot|renovate|copilot|claude|cursor|coderabbit|mend|snyk)\b/i;
const PRIVILEGED_TRIGGERS = [
  "pull_request_target",
  "workflow_run",
  "repository_dispatch",
  "issue_comment"
];
const AUTOMATION_TRIGGERS = [
  "workflow_run",
  "workflow_dispatch",
  "repository_dispatch",
  "schedule",
  "issue_comment",
  "pull_request_target"
];

const DEFAULT_PERMISSIONS = {
  actions: "none",
  "artifact-metadata": "none",
  attestations: "none",
  checks: "none",
  contents: "read",
  deployments: "none",
  "id-token": "none",
  issues: "none",
  discussions: "none",
  models: "none",
  packages: "none",
  pages: "none",
  "pull-requests": "none",
  "security-events": "none",
  statuses: "none",
  "vulnerability-alerts": "none"
};

function walkFiles(rootDir) {
  const workflowDir = path.join(rootDir, ".github", "workflows");
  if (!fs.existsSync(workflowDir)) {
    return [];
  }

  return fs
    .readdirSync(workflowDir, { withFileTypes: true })
    .filter((entry) => entry.isFile())
    .map((entry) => path.join(workflowDir, entry.name))
    .filter((filePath) => WORKFLOW_EXTENSIONS.has(path.extname(filePath).toLowerCase()));
}

function asPlain(value) {
  if (value instanceof Scalar) {
    return value.value;
  }
  return value;
}

function nodeToValue(node) {
  if (!node) {
    return undefined;
  }
  return node.toJSON ? node.toJSON() : node;
}

function getMapValue(mapNode, key) {
  if (!isMap(mapNode)) {
    return undefined;
  }

  const pair = mapNode.items.find((item) => asPlain(item.key) === key);
  return pair?.value;
}

function getStringNodeValue(mapNode, key) {
  const valueNode = getMapValue(mapNode, key);
  const value = nodeToValue(valueNode);
  return typeof value === "string" ? value : undefined;
}

function getObjectValue(mapNode, key) {
  const valueNode = getMapValue(mapNode, key);
  const value = nodeToValue(valueNode);
  return value && typeof value === "object" && !Array.isArray(value) ? value : undefined;
}

function getSequenceItems(mapNode, key) {
  const valueNode = getMapValue(mapNode, key);
  return isSeq(valueNode) ? valueNode.items : [];
}

function getLocation(doc, node, fallbackText) {
  if (!node?.range || !doc.lineCounter) {
    return {
      text: fallbackText,
      startLine: null
    };
  }

  try {
    const pos = doc.lineCounter.linePos(node.range[0]);
    return {
      text: `line ${pos.line}`,
      startLine: pos.line
    };
  } catch {
    return {
      text: fallbackText,
      startLine: null
    };
  }
}

function normalizeOn(onValue) {
  if (!onValue) {
    return [];
  }

  if (typeof onValue === "string") {
    return [onValue];
  }

  if (Array.isArray(onValue)) {
    return onValue.filter((value) => typeof value === "string");
  }

  if (typeof onValue === "object") {
    return Object.keys(onValue);
  }

  return [];
}

function flattenPermissions(value) {
  if (!value) {
    return null;
  }

  if (typeof value === "string") {
    return value;
  }

  if (typeof value === "object") {
    return value;
  }

  return null;
}

function resolvePermissions(workflowPermissions, jobPermissions) {
  const merged = { ...DEFAULT_PERMISSIONS };

  for (const current of [workflowPermissions, jobPermissions]) {
    if (!current) {
      continue;
    }

    if (current === "read-all") {
      for (const key of Object.keys(merged)) {
        merged[key] = key === "id-token" ? "none" : "read";
      }
      continue;
    }

    if (current === "write-all") {
      for (const key of Object.keys(merged)) {
        merged[key] = key === "vulnerability-alerts" ? "read" : "write";
      }
      continue;
    }

    if (typeof current === "object") {
      for (const [key, value] of Object.entries(current)) {
        merged[key] = value;
      }
    }
  }

  return merged;
}

function collectSecretRefs(text) {
  const found = new Set();

  for (const match of text.matchAll(SECRET_REF_PATTERN)) {
    found.add(match[1]);
  }

  return [...found];
}

function secretishKeys(obj) {
  if (!obj || typeof obj !== "object") {
    return [];
  }

  return Object.keys(obj).filter((key) => SECRETISH_PATTERN.test(key));
}

function isFullShaRef(ref) {
  const parts = ref.split("@");
  return parts.length === 2 && /^[a-f0-9]{40}$/i.test(parts[1]);
}

function isExternalUses(ref) {
  if (ref.startsWith("./") || ref.startsWith("docker://")) {
    return false;
  }

  return ref.includes("/") && ref.includes("@");
}

function isThirdPartyUses(ref) {
  if (!isExternalUses(ref)) {
    return false;
  }

  const slug = ref.split("@")[0].toLowerCase();
  return !slug.startsWith("actions/");
}

function makeFingerprint(finding) {
  return crypto
    .createHash("sha1")
    .update([
      finding.ruleId,
      finding.relativeFile,
      finding.workflow,
      finding.job ?? "",
      finding.step ?? "",
      String(finding.location.startLine ?? "")
    ].join("|"))
    .digest("hex");
}

function normalizeFinding(rootDir, config, finding) {
  if (!isRuleEnabled(config, finding.ruleId)) {
    return null;
  }

  const rule = RULES[finding.ruleId];
  const severity = getConfiguredSeverity(config, finding.ruleId) ?? finding.severity ?? rule?.defaultSeverity ?? "medium";
  const relativeFile = path.relative(rootDir, finding.file);

  const normalized = {
    severity,
    ruleId: finding.ruleId,
    message: finding.message,
    file: finding.file,
    relativeFile,
    location: finding.location,
    workflow: finding.workflow,
    job: finding.job ?? null,
    step: finding.step ?? null,
    metadata: finding.metadata ?? {}
  };

  if (shouldIgnoreFinding(config, normalized)) {
    return null;
  }

  return {
    ...normalized,
    fingerprint: makeFingerprint(normalized)
  };
}

function addFinding(context, finding) {
  const normalized = normalizeFinding(context.rootDir, context.config, finding);
  if (normalized) {
    context.findings.push(normalized);
  }
}

function scanUsesSteps({ context, doc, filePath, workflowName, jobName, steps }) {
  for (const stepNode of steps) {
    if (!isMap(stepNode)) {
      continue;
    }

    const usesValue = getStringNodeValue(stepNode, "uses");
    if (!usesValue || !isExternalUses(usesValue) || isAllowedAction(context.config, usesValue)) {
      continue;
    }

    if (!isFullShaRef(usesValue)) {
      addFinding(context, {
        severity: isThirdPartyUses(usesValue) ? "high" : "medium",
        ruleId: "unpinned-action",
        message: `Action reference "${usesValue}" is not pinned to a full commit SHA.`,
        file: filePath,
        location: getLocation(doc, getMapValue(stepNode, "uses"), "uses"),
        workflow: workflowName,
        job: jobName,
        step: getStringNodeValue(stepNode, "name") ?? null,
        metadata: {
          uses: usesValue,
          thirdParty: isThirdPartyUses(usesValue)
        }
      });
    }
  }
}

function scanPermissions({
  context,
  doc,
  filePath,
  workflowName,
  workflowTriggers,
  workflowPermissions,
  jobName,
  jobPermissionsNode,
  jobPermissionsValue,
  effectivePermissions,
  environmentName,
  environmentLocation
}) {
  if (workflowPermissions === null && jobPermissionsValue === null) {
    addFinding(context, {
      severity: "medium",
      ruleId: "missing-permissions",
      message:
        "Workflow does not declare explicit GITHUB_TOKEN permissions; blast radius depends on repository defaults.",
      file: filePath,
      location: {
        text: "workflow",
        startLine: null
      },
      workflow: workflowName,
      job: jobName,
      metadata: {
        triggers: workflowTriggers
      }
    });
  }

  if (workflowPermissions === "write-all" || jobPermissionsValue === "write-all") {
    addFinding(context, {
      severity: "high",
      ruleId: "write-all-permissions",
      message: "Workflow grants write-all permissions to GITHUB_TOKEN.",
      file: filePath,
      location: getLocation(doc, jobPermissionsNode, "permissions"),
      workflow: workflowName,
      job: jobName
    });
  }

  const riskyScopes = ["contents", "packages", "actions", "deployments", "id-token"];
  const grantedWrites = riskyScopes.filter((scope) => effectivePermissions[scope] === "write");

  if (
    grantedWrites.length > 0 &&
    workflowTriggers.some((trigger) => PRIVILEGED_TRIGGERS.includes(trigger))
  ) {
    addFinding(context, {
      severity: "high",
      ruleId: "privileged-trigger",
      message: `Privileged trigger with write-capable token scopes: ${grantedWrites.join(", ")}.`,
      file: filePath,
      location: getLocation(doc, jobPermissionsNode, "permissions"),
      workflow: workflowName,
      job: jobName,
      metadata: {
        triggers: workflowTriggers,
        permissions: grantedWrites
      }
    });
  }

  if (
    environmentName &&
    PROD_NAME_PATTERN.test(environmentName) &&
    (effectivePermissions.deployments === "write" || effectivePermissions["id-token"] === "write")
  ) {
    addFinding(context, {
      severity: "high",
        ruleId: "prod-deploy-permissions",
        message: `Production-like environment "${environmentName}" is paired with deployment-capable token permissions.`,
        file: filePath,
        location: environmentLocation,
        workflow: workflowName,
        job: jobName,
        metadata: {
          environment: environmentName
        }
    });
  }
}

function scanInstallScripts({
  context,
  doc,
  filePath,
  workflowName,
  jobName,
  steps,
  jobEnv,
  workflowEnv,
  environmentName,
  effectivePermissions
}) {
  const inheritedSecretishKeys = [...secretishKeys(workflowEnv), ...secretishKeys(jobEnv)];

  for (const stepNode of steps) {
    if (!isMap(stepNode)) {
      continue;
    }

    const runValue = getStringNodeValue(stepNode, "run");
    if (!runValue || !INSTALL_PATTERN.test(runValue)) {
      continue;
    }

    const stepEnv = getObjectValue(stepNode, "env");
    const directSecretRefs = collectSecretRefs(runValue);
    const envSecretRefs = collectSecretRefs(JSON.stringify(stepEnv ?? {}));
    const secretishEnv = secretishKeys(stepEnv);
    const touchesCloudAuth = steps.some((candidate) => {
      if (!isMap(candidate)) {
        return false;
      }
      const usesValue = getStringNodeValue(candidate, "uses");
      return typeof usesValue === "string" && CLOUD_AUTH_USES_PATTERN.test(usesValue);
    });

    const combinedSignals = [
      ...inheritedSecretishKeys,
      ...secretishEnv,
      ...directSecretRefs,
      ...envSecretRefs
    ];

    const hasSecretSignal =
      combinedSignals.length > 0 ||
      SECRETISH_PATTERN.test(runValue) ||
      Boolean(environmentName && PROD_NAME_PATTERN.test(environmentName)) ||
      effectivePermissions["id-token"] === "write" ||
      touchesCloudAuth;

    if (!hasSecretSignal) {
      continue;
    }

    addFinding(context, {
      severity: environmentName && PROD_NAME_PATTERN.test(environmentName) ? "critical" : "high",
      ruleId: "secret-touching-install-script",
      message:
        "Installer or bootstrap script runs in a context that appears to expose secrets, tokens, cloud auth, or production environment access.",
      file: filePath,
      location: getLocation(doc, getMapValue(stepNode, "run"), "run"),
      workflow: workflowName,
      job: jobName,
      step: getStringNodeValue(stepNode, "name") ?? null,
      metadata: {
        secretSignals: [...new Set(combinedSignals)],
        environment: environmentName ?? null
      }
    });
  }
}

function scanAgentTriggered({
  context,
  doc,
  filePath,
  workflowName,
  workflowTriggers,
  jobName,
  steps,
  environmentName,
  jobIf,
  workflowEnv,
  jobEnv,
  effectivePermissions
}) {
  const automationFriendlyTrigger = workflowTriggers.some((trigger) =>
    AUTOMATION_TRIGGERS.includes(trigger)
  );

  if (!automationFriendlyTrigger) {
    return;
  }

  const workflowText = JSON.stringify({
    workflowEnv,
    jobEnv,
    if: jobIf
  });
  const touchesProd =
    Boolean(environmentName && PROD_NAME_PATTERN.test(environmentName)) ||
    PROD_NAME_PATTERN.test(workflowText);
  const botSignals =
    BOT_PATTERN.test(jobIf ?? "") ||
    steps.some((stepNode) => {
      if (!isMap(stepNode)) {
        return false;
      }

      const runValue = getStringNodeValue(stepNode, "run") ?? "";
      const withValue = getObjectValue(stepNode, "with") ?? {};
      const text = `${runValue}\n${JSON.stringify(withValue)}`;
      return BOT_PATTERN.test(text);
    });
  const canReachCreds =
    effectivePermissions["id-token"] === "write" ||
    effectivePermissions.deployments === "write" ||
    effectivePermissions.contents === "write" ||
    SECRET_REF_SINGLE_PATTERN.test(JSON.stringify({ workflowEnv, jobEnv })) ||
    steps.some((stepNode) => {
      if (!isMap(stepNode)) {
        return false;
      }

      const usesValue = getStringNodeValue(stepNode, "uses") ?? "";
      const runValue = getStringNodeValue(stepNode, "run") ?? "";
      return CLOUD_AUTH_USES_PATTERN.test(usesValue) || SECRET_REF_SINGLE_PATTERN.test(runValue);
    });

  if (!touchesProd || !canReachCreds) {
    return;
  }

  addFinding(context, {
    severity: botSignals ? "critical" : "high",
    ruleId: "agent-privileged-workflow",
    message:
      "Automation-friendly trigger can reach production-like credentials, deployment paths, or cloud federation. Review actor gates and secret boundaries.",
    file: filePath,
    location: getLocation(doc, getMapValue(doc.contents, "on"), "on"),
    workflow: workflowName,
    job: jobName,
    metadata: {
      triggers: workflowTriggers,
      environment: environmentName ?? null,
      botSignals
    }
  });
}

function scanWorkflowFile(context, filePath) {
  const source = fs.readFileSync(filePath, "utf8");
  const lineCounter = new LineCounter();
  const doc = parseDocument(source, {
    lineCounter,
    prettyErrors: false,
    strict: false
  });
  const jobContexts = [];

  if (doc.errors.length > 0 || !isMap(doc.contents)) {
    addFinding(context, {
      ruleId: "invalid-workflow",
      message: "Workflow YAML could not be parsed reliably.",
      file: filePath,
      location: {
        text: "file",
        startLine: null
      },
      workflow: path.basename(filePath)
    });
    return jobContexts;
  }

  const workflowName = getStringNodeValue(doc.contents, "name") ?? path.basename(filePath);
  const workflowTriggers = normalizeOn(nodeToValue(getMapValue(doc.contents, "on")));
  const workflowPermissionsNode = getMapValue(doc.contents, "permissions");
  const workflowPermissions = flattenPermissions(nodeToValue(workflowPermissionsNode));
  const workflowEnv = getObjectValue(doc.contents, "env") ?? {};
  const jobsNode = getMapValue(doc.contents, "jobs");

  if (!isMap(jobsNode)) {
    return jobContexts;
  }

  for (const jobPair of jobsNode.items) {
    const jobName = asPlain(jobPair.key);
    const jobNode = jobPair.value;
    if (!isMap(jobNode)) {
      continue;
    }

    const steps = getSequenceItems(jobNode, "steps");
    const environmentNode = getMapValue(jobNode, "environment");
    const environmentValue = nodeToValue(environmentNode);
    const environmentName =
      typeof environmentValue === "string"
        ? environmentValue
        : environmentValue?.name;
    const jobPermissionsNode = getMapValue(jobNode, "permissions");
    const jobPermissionsValue = flattenPermissions(nodeToValue(jobPermissionsNode));
    const effectivePermissions = resolvePermissions(workflowPermissions, jobPermissionsValue);
    const jobEnv = getObjectValue(jobNode, "env") ?? {};
    const jobIf = getStringNodeValue(jobNode, "if");

    jobContexts.push({
      file: filePath,
      workflow: workflowName,
      job: jobName,
      environmentName: environmentName ?? null,
      workflowTriggers,
      workflowPermissions,
      jobPermissionsValue,
      effectivePermissions,
      environmentLocation: getLocation(doc, environmentNode, "environment")
    });

    scanUsesSteps({
      context,
      doc,
      filePath,
      workflowName,
      jobName,
      steps
    });
    scanPermissions({
      context,
      doc,
      filePath,
      workflowName,
      workflowTriggers,
      workflowPermissions,
      jobName,
      jobPermissionsNode: jobPermissionsNode ?? workflowPermissionsNode,
      jobPermissionsValue,
      effectivePermissions,
      environmentName,
      environmentLocation: getLocation(doc, environmentNode, "environment")
    });
    scanInstallScripts({
      context,
      doc,
      filePath,
      workflowName,
      jobName,
      steps,
      jobEnv,
      workflowEnv,
      environmentName,
      effectivePermissions
    });
    scanAgentTriggered({
      context,
      doc,
      filePath,
      workflowName,
      workflowTriggers,
      jobName,
      steps,
      environmentName,
      jobIf,
      workflowEnv,
      jobEnv,
      effectivePermissions
    });
  }

  return jobContexts;
}

function summarizeFindings(findings) {
  const bySeverity = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const finding of findings) {
    bySeverity[finding.severity] = (bySeverity[finding.severity] ?? 0) + 1;
  }

  return bySeverity;
}

function applyEnrichmentFindings(context, jobContexts, enrichment) {
  const defaultPermissions =
    enrichment.repository?.workflowPermissions?.default_workflow_permissions ?? null;

  if (defaultPermissions === "write") {
    for (const jobContext of jobContexts) {
      if (jobContext.workflowPermissions !== null || jobContext.jobPermissionsValue !== null) {
        continue;
      }

      addFinding(context, {
        severity: "high",
        ruleId: "write-default-permissions",
        message:
          "Repository default workflow permissions are write-enabled, and this workflow does not narrow them with an explicit permissions block.",
        file: jobContext.file,
        location: {
          text: "workflow",
          startLine: null
        },
        workflow: jobContext.workflow,
        job: jobContext.job,
        metadata: {
          defaultWorkflowPermissions: defaultPermissions
        }
      });
    }
  }

  for (const jobContext of jobContexts) {
    if (!jobContext.environmentName || !PROD_NAME_PATTERN.test(jobContext.environmentName)) {
      continue;
    }

    const environment = enrichment.environments?.[jobContext.environmentName];
    if (!environment?.exists) {
      continue;
    }

    const protectionRules = Array.isArray(environment.protectionRules) ? environment.protectionRules : [];
    const customRules = Array.isArray(environment.protectionRulesApi) ? environment.protectionRulesApi : [];
    const hasRequiredReviewers = protectionRules.some((rule) => rule.type === "required_reviewers");
    const hasWaitTimer = protectionRules.some((rule) => rule.type === "wait_timer");
    const hasCustomRules = customRules.length > 0;

    if (!hasRequiredReviewers && !hasWaitTimer && !hasCustomRules) {
      addFinding(context, {
        severity: "critical",
        ruleId: "unprotected-production-environment",
        message: `Production-like environment "${jobContext.environmentName}" has no required reviewers, wait timer, or custom deployment protection rules.`,
        file: jobContext.file,
        location: jobContext.environmentLocation,
        workflow: jobContext.workflow,
        job: jobContext.job,
        metadata: {
          environment: jobContext.environmentName,
          htmlUrl: environment.htmlUrl
        }
      });
    }
  }
}

export async function scanRepository(rootDir, options = {}) {
  const absoluteRoot = path.resolve(rootDir);
  const config = options.config ?? loadConfig(absoluteRoot, options.configPath);
  const workflowFiles = walkFiles(absoluteRoot);
  const context = {
    rootDir: absoluteRoot,
    config,
    findings: []
  };
  const jobContexts = workflowFiles.flatMap((filePath) => scanWorkflowFile(context, filePath));

  const environmentNames = [...new Set(jobContexts.map((job) => job.environmentName).filter(Boolean))];
  const repo = options.repo ?? options.github?.repo ?? config.github?.repo ?? null;
  const token = options.githubToken ?? options.github?.token ?? config.github?.token ?? null;
  const apiBaseUrl =
    options.apiBaseUrl ?? options.github?.apiBaseUrl ?? config.github?.apiBaseUrl ?? "https://api.github.com";
  const enrich = options.enrich !== false && Boolean(repo);

  let enrichment = {
    enabled: false,
    repo,
    warnings: [],
    repository: null,
    environments: {}
  };

  if (enrich) {
    enrichment = {
      ...(await enrichRepository({
        repo,
        token,
        apiBaseUrl,
        environmentNames
      })),
      repo
    };
    applyEnrichmentFindings(context, jobContexts, enrichment);
  }

  context.findings.sort((left, right) => {
    const severityDiff = getSeverityRank(right.severity) - getSeverityRank(left.severity);
    if (severityDiff !== 0) {
      return severityDiff;
    }

    return left.relativeFile.localeCompare(right.relativeFile);
  });

  const bySeverity = summarizeFindings(context.findings);

  return {
    tool: "ActionPin",
    version: VERSION,
    scannedAt: new Date().toISOString(),
    rootDir: absoluteRoot,
    workflowFiles,
    config: {
      sourcePath: config.sourcePath
    },
    enrichment,
    summary: {
      workflows: workflowFiles.length,
      findings: context.findings.length,
      ...bySeverity
    },
    findings: context.findings
  };
}

export function shouldFail(report, threshold = "low") {
  if (threshold === "none") {
    return false;
  }

  const thresholdRank = SEVERITY_ORDER.indexOf(threshold);
  if (thresholdRank === -1) {
    throw new Error(`Unsupported severity threshold "${threshold}".`);
  }

  return report.findings.some((finding) => getSeverityRank(finding.severity) >= thresholdRank);
}
