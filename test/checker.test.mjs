import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { scanRepository, shouldFail } from "../src/checker.mjs";
import { loadConfig } from "../src/config.mjs";
import { formatSarif } from "../src/formatters.mjs";

const fixturesDir = path.join(process.cwd(), "test", "fixtures");

async function run(name, fn) {
  try {
    await fn();
    process.stdout.write(`ok - ${name}\n`);
  } catch (error) {
    process.stderr.write(`not ok - ${name}\n${error.stack}\n`);
    process.exitCode = 1;
  }
}

function createTempRepo(files) {
  const repoDir = fs.mkdtempSync(path.join(os.tmpdir(), "actionpin-"));

  for (const [relativePath, content] of Object.entries(files)) {
    const absolutePath = path.join(repoDir, relativePath);
    fs.mkdirSync(path.dirname(absolutePath), { recursive: true });
    fs.writeFileSync(absolutePath, content, "utf8");
  }

  return repoDir;
}

async function startMockGitHubServer(routes) {
  const server = http.createServer((request, response) => {
    const route = routes[request.url];
    if (!route) {
      response.writeHead(404, { "Content-Type": "application/json" });
      response.end(JSON.stringify({ message: "Not Found" }));
      return;
    }

    response.writeHead(route.status ?? 200, { "Content-Type": "application/json" });
    response.end(JSON.stringify(route.body ?? {}));
  });

  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const address = server.address();

  return {
    baseUrl: `http://127.0.0.1:${address.port}`,
    close: async () => {
      await new Promise((resolve) => server.close(resolve));
    }
  };
}

await run("flags risky workflow patterns", async () => {
  const report = await scanRepository(path.join(fixturesDir, "risky"));
  const ruleIds = new Set(report.findings.map((finding) => finding.ruleId));

  assert.equal(report.summary.findings >= 4, true);
  assert.equal(ruleIds.has("unpinned-action"), true);
  assert.equal(ruleIds.has("write-all-permissions"), true);
  assert.equal(ruleIds.has("secret-touching-install-script"), true);
  assert.equal(ruleIds.has("agent-privileged-workflow"), true);
  assert.equal(shouldFail(report, "critical"), true);
});

await run("accepts tightly scoped workflow", async () => {
  const report = await scanRepository(path.join(fixturesDir, "safe"));
  assert.equal(report.summary.findings, 0);
  assert.equal(shouldFail(report, "low"), false);
});

await run("honors config allowlists and ignored rules", async () => {
  const repoDir = createTempRepo({
    ".github/workflows/check.yml": `name: Check
on: push
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: docker/login-action@v3
`,
    "actionpin.config.yml": `allow:
  actions:
    - docker/login-action
rules:
  missing-permissions: off
`
  });

  const config = loadConfig(repoDir);
  const report = await scanRepository(repoDir, { config });

  assert.equal(report.summary.findings, 0);
  assert.equal(report.config.sourcePath.endsWith("actionpin.config.yml"), true);
});

await run("emits SARIF for code scanning", async () => {
  const report = await scanRepository(path.join(fixturesDir, "risky"));
  const sarif = formatSarif(report);

  assert.equal(sarif.version, "2.1.0");
  assert.equal(Array.isArray(sarif.runs[0].results), true);
  assert.equal(sarif.runs[0].results.length, report.findings.length);
});

await run("adds GitHub enrichment findings for write defaults and unprotected production", async () => {
  const repoDir = createTempRepo({
    ".github/workflows/deploy.yml": `name: Deploy
on:
  workflow_dispatch:
jobs:
  release:
    runs-on: ubuntu-latest
    environment: production
    steps:
      - run: echo deploy
`
  });

  const server = await startMockGitHubServer({
    "/repos/acme/platform/actions/permissions": {
      body: { enabled: true, allowed_actions: "all" }
    },
    "/repos/acme/platform/actions/permissions/workflow": {
      body: { default_workflow_permissions: "write", can_approve_pull_request_reviews: false }
    },
    "/repos/acme/platform/environments/production": {
      body: {
        name: "production",
        protection_rules: [],
        deployment_branch_policy: null,
        html_url: "https://github.com/acme/platform/deployments/activity_log?environment=production"
      }
    },
    "/repos/acme/platform/environments/production/deployment_protection_rules": {
      body: {
        custom_deployment_protection_rules: []
      }
    }
  });

  try {
    const report = await scanRepository(repoDir, {
      repo: "acme/platform",
      apiBaseUrl: server.baseUrl
    });
    const ruleIds = new Set(report.findings.map((finding) => finding.ruleId));

    assert.equal(ruleIds.has("write-default-permissions"), true);
    assert.equal(ruleIds.has("unprotected-production-environment"), true);
    assert.equal(report.enrichment.enabled, true);
  } finally {
    await server.close();
  }
});
