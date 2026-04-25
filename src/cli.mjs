#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import process from "node:process";
import { scanRepository, shouldFail } from "./checker.mjs";
import { loadConfig } from "./config.mjs";
import { formatSarif, formatText } from "./formatters.mjs";

const VERSION = "0.2.0";

function printHelp() {
  process.stdout.write(`ActionPin

Usage:
  actionpin [path] [options]

Checks GitHub Actions workflows for:
  - unpinned third-party actions
  - broad or missing GITHUB_TOKEN permissions
  - install/bootstrap scripts that run near secrets
  - agent-friendly triggers that can reach production credentials

Options:
  --format text|json|sarif     Output format (default: text)
  --output <file>             Write report to a file
  --fail-on none|low|medium|high|critical
                              Exit non-zero on findings at or above this severity (default: low)
  --config <file>             Load config from an explicit path
  --repo <owner/repo>         Enable GitHub API enrichment for a repository
  --github-token <token>      Token for GitHub API enrichment
  --api-base-url <url>        Override the GitHub API base URL
  --no-enrich                 Disable GitHub API enrichment
  --version                   Print version
  --help                      Print help
`);
}

function parseArgs(argv) {
  const args = {
    target: process.cwd(),
    format: "text",
    failOn: "low",
    enrich: true
  };

  for (let index = 0; index < argv.length; index += 1) {
    const current = argv[index];
    if (current === "--help" || current === "-h") {
      args.help = true;
      continue;
    }

    if (current === "--version" || current === "-v") {
      args.version = true;
      continue;
    }

    if (current === "--format") {
      args.format = argv[index + 1] ?? "text";
      index += 1;
      continue;
    }

    if (current === "--output") {
      args.output = argv[index + 1];
      index += 1;
      continue;
    }

    if (current === "--fail-on") {
      args.failOn = argv[index + 1] ?? "low";
      index += 1;
      continue;
    }

    if (current === "--config") {
      args.configPath = argv[index + 1];
      index += 1;
      continue;
    }

    if (current === "--repo") {
      args.repo = argv[index + 1];
      index += 1;
      continue;
    }

    if (current === "--github-token") {
      args.githubToken = argv[index + 1];
      index += 1;
      continue;
    }

    if (current === "--api-base-url") {
      args.apiBaseUrl = argv[index + 1];
      index += 1;
      continue;
    }

    if (current === "--no-enrich") {
      args.enrich = false;
      continue;
    }

    if (!current.startsWith("--")) {
      args.target = current;
    }
  }

  return args;
}

function serializeReport(report, format) {
  if (format === "json") {
    return `${JSON.stringify(report, null, 2)}\n`;
  }

  if (format === "sarif") {
    return `${JSON.stringify(formatSarif(report), null, 2)}\n`;
  }

  return formatText(report);
}

const args = parseArgs(process.argv.slice(2));

if (args.help) {
  printHelp();
  process.exit(0);
}

if (args.version) {
  process.stdout.write(`${VERSION}\n`);
  process.exit(0);
}

if (!["text", "json", "sarif"].includes(args.format)) {
  process.stderr.write(`Unsupported format: ${args.format}\n`);
  process.exit(1);
}

const targetPath = path.resolve(args.target);
const config = loadConfig(targetPath, args.configPath);
const report = await scanRepository(targetPath, {
  config,
  configPath: args.configPath,
  repo: args.repo ?? process.env.GITHUB_REPOSITORY ?? null,
  githubToken: args.githubToken ?? process.env.GITHUB_TOKEN ?? null,
  apiBaseUrl: args.apiBaseUrl,
  enrich: args.enrich
});
const output = serializeReport(report, args.format);

if (args.output) {
  fs.writeFileSync(path.resolve(args.output), output, "utf8");
  if (args.format === "text") {
    process.stdout.write(output);
  } else {
    process.stdout.write(`Wrote ${args.format} report to ${path.resolve(args.output)}\n`);
  }
} else {
  process.stdout.write(output);
}

process.exit(shouldFail(report, args.failOn) ? 1 : 0);
