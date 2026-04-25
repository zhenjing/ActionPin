import fs from "node:fs";
import path from "node:path";
import { parse } from "yaml";

const DEFAULT_CONFIG = {
  rules: {},
  ignore: [],
  allow: {
    actions: []
  },
  github: {}
};

const DISCOVERY_FILES = [
  "actionpin.config.json",
  "actionpin.config.yaml",
  "actionpin.config.yml",
  ".actionpinrc",
  ".actionpinrc.json",
  ".actionpinrc.yaml",
  ".actionpinrc.yml"
];

function normalizeRuleSetting(value) {
  if (typeof value === "string") {
    return value.toLowerCase();
  }

  if (value === false) {
    return "off";
  }

  return null;
}

function parseConfigFile(filePath) {
  const source = fs.readFileSync(filePath, "utf8");
  const ext = path.extname(filePath).toLowerCase();

  if (ext === ".json") {
    return JSON.parse(source);
  }

  if (path.basename(filePath) === ".actionpinrc") {
    try {
      return JSON.parse(source);
    } catch {
      return parse(source) ?? {};
    }
  }

  return parse(source) ?? {};
}

export function findConfigFile(rootDir) {
  for (const fileName of DISCOVERY_FILES) {
    const candidate = path.join(rootDir, fileName);
    if (fs.existsSync(candidate)) {
      return candidate;
    }
  }

  return null;
}

export function loadConfig(rootDir, explicitPath) {
  const configPath = explicitPath ? path.resolve(explicitPath) : findConfigFile(rootDir);
  if (!configPath) {
    return {
      ...DEFAULT_CONFIG,
      sourcePath: null
    };
  }

  const parsed = parseConfigFile(configPath);

  return {
    rules: parsed.rules && typeof parsed.rules === "object" ? parsed.rules : {},
    ignore: Array.isArray(parsed.ignore) ? parsed.ignore : [],
    allow: {
      actions: Array.isArray(parsed.allow?.actions) ? parsed.allow.actions : []
    },
    github: parsed.github && typeof parsed.github === "object" ? parsed.github : {},
    sourcePath: configPath
  };
}

export function getRuleSetting(config, ruleId) {
  return normalizeRuleSetting(config.rules?.[ruleId]);
}

export function isRuleEnabled(config, ruleId) {
  return getRuleSetting(config, ruleId) !== "off";
}

export function getConfiguredSeverity(config, ruleId) {
  const setting = getRuleSetting(config, ruleId);
  if (setting === "low" || setting === "medium" || setting === "high" || setting === "critical") {
    return setting;
  }

  return null;
}

function normalizeRelativePath(filePath) {
  return filePath.split(path.sep).join("/");
}

function matchesIgnore(ignoreEntry, finding) {
  if (ignoreEntry.ruleId && ignoreEntry.ruleId !== finding.ruleId) {
    return false;
  }

  if (ignoreEntry.workflow && ignoreEntry.workflow !== finding.workflow) {
    return false;
  }

  if (ignoreEntry.job && ignoreEntry.job !== finding.job) {
    return false;
  }

  if (ignoreEntry.step && ignoreEntry.step !== finding.step) {
    return false;
  }

  if (ignoreEntry.file) {
    const expected = normalizeRelativePath(ignoreEntry.file);
    const actual = normalizeRelativePath(finding.relativeFile);
    if (actual !== expected && !actual.endsWith(`/${expected}`)) {
      return false;
    }
  }

  return true;
}

export function shouldIgnoreFinding(config, finding) {
  return config.ignore.some((ignoreEntry) => ignoreEntry && typeof ignoreEntry === "object" && matchesIgnore(ignoreEntry, finding));
}

export function isAllowedAction(config, usesValue) {
  const slug = usesValue.split("@")[0].toLowerCase();
  return config.allow.actions.some((item) => {
    if (typeof item !== "string") {
      return false;
    }

    const normalized = item.toLowerCase();
    return normalized === slug || normalized === usesValue.toLowerCase();
  });
}
