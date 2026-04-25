export const SEVERITY_ORDER = ["low", "medium", "high", "critical"];

export const RULES = {
  "invalid-workflow": {
    defaultSeverity: "medium",
    shortDescription: "Workflow YAML is invalid or unsupported",
    fullDescription:
      "ActionPin could not parse the workflow reliably, so the rest of the checks may be incomplete for that file.",
    helpUri: "https://docs.github.com/en/actions/using-workflows/workflow-syntax-for-github-actions"
  },
  "unpinned-action": {
    defaultSeverity: "high",
    shortDescription: "External action is not pinned to a full commit SHA",
    fullDescription:
      "Third-party actions should be pinned to an immutable 40-character commit SHA to reduce supply-chain risk from retagged or compromised releases.",
    helpUri: "https://docs.github.com/en/actions/security-for-github-actions/security-guides/security-hardening-for-github-actions"
  },
  "missing-permissions": {
    defaultSeverity: "medium",
    shortDescription: "Workflow does not declare explicit GITHUB_TOKEN permissions",
    fullDescription:
      "When workflow or job permissions are omitted, the effective token scope depends on repository or organization defaults instead of least-privilege workflow intent.",
    helpUri: "https://docs.github.com/en/actions/using-jobs/assigning-permissions-to-jobs"
  },
  "write-all-permissions": {
    defaultSeverity: "high",
    shortDescription: "Workflow grants write-all token permissions",
    fullDescription:
      "The write-all shortcut expands GITHUB_TOKEN privileges across most scopes and makes lateral movement easier after any action or script compromise.",
    helpUri: "https://docs.github.com/en/actions/using-jobs/assigning-permissions-to-jobs"
  },
  "privileged-trigger": {
    defaultSeverity: "high",
    shortDescription: "Privileged trigger can run with write-capable token scopes",
    fullDescription:
      "Triggers such as workflow_run, repository_dispatch, pull_request_target, and issue_comment deserve stricter trust boundaries when they can write code, packages, deployments, or OIDC tokens.",
    helpUri: "https://docs.github.com/en/actions/security-for-github-actions/security-guides/security-hardening-for-github-actions"
  },
  "prod-deploy-permissions": {
    defaultSeverity: "high",
    shortDescription: "Production-like environment is paired with deployment-capable token scopes",
    fullDescription:
      "Jobs that target production-like environments should keep deployment and OIDC permissions narrow and guarded by environment protections.",
    helpUri: "https://docs.github.com/en/actions/reference/environments"
  },
  "secret-touching-install-script": {
    defaultSeverity: "high",
    shortDescription: "Install or bootstrap script runs near secrets or cloud credentials",
    fullDescription:
      "Package installers, curl-pipe-shell bootstrap scripts, and similar setup commands should not execute in contexts that also expose secrets, cloud federation, or production credentials.",
    helpUri: "https://docs.github.com/en/actions/security-for-github-actions/security-guides/security-hardening-for-github-actions"
  },
  "agent-privileged-workflow": {
    defaultSeverity: "high",
    shortDescription: "Automation-friendly trigger can reach production-like credentials",
    fullDescription:
      "Agent or bot initiated flows should not have a straight path to production deployments, cloud federation, or high-value secrets without stronger approval boundaries.",
    helpUri: "https://docs.github.com/en/actions/reference/events-that-trigger-workflows"
  },
  "write-default-permissions": {
    defaultSeverity: "high",
    shortDescription: "Repository default workflow permissions are write-enabled",
    fullDescription:
      "If workflows do not declare explicit permissions and the repository default is write, every missing-permissions workflow inherits a broader token than intended.",
    helpUri: "https://docs.github.com/en/rest/actions/permissions"
  },
  "unprotected-production-environment": {
    defaultSeverity: "critical",
    shortDescription: "Production environment lacks reviewers or deployment protection",
    fullDescription:
      "A production-like environment without required reviewers, wait timers, or custom deployment protection rules is easier to reach from a compromised workflow.",
    helpUri: "https://docs.github.com/en/actions/reference/environments"
  }
};

export function getSeverityRank(severity) {
  const index = SEVERITY_ORDER.indexOf(severity);
  return index === -1 ? -1 : index;
}
