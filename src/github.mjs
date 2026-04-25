const API_VERSION = "2026-03-10";

function buildHeaders(token) {
  const headers = {
    Accept: "application/vnd.github+json",
    "X-GitHub-Api-Version": API_VERSION,
    "User-Agent": "ActionPin/0.2.0"
  };

  if (token) {
    headers.Authorization = `Bearer ${token}`;
  }

  return headers;
}

async function requestJson(baseUrl, pathname, token) {
  let response;
  try {
    response = await fetch(`${baseUrl}${pathname}`, {
      headers: buildHeaders(token)
    });
  } catch (error) {
    return {
      ok: false,
      status: 0,
      error: error instanceof Error ? error.message : String(error)
    };
  }

  if (response.status === 404) {
    return { ok: false, status: 404, data: null };
  }

  if (!response.ok) {
    const body = await response.text();
    return {
      ok: false,
      status: response.status,
      error: body || response.statusText
    };
  }

  return {
    ok: true,
    status: response.status,
    data: await response.json()
  };
}

function encodeEnvironmentName(name) {
  return encodeURIComponent(name).replace(/%2F/g, "%252F");
}

export async function enrichRepository({ repo, token, apiBaseUrl = "https://api.github.com", environmentNames = [] }) {
  if (!repo) {
    return {
      enabled: false,
      warnings: [],
      repository: null,
      environments: {}
    };
  }

  const [owner, name] = repo.split("/");
  if (!owner || !name) {
    return {
      enabled: false,
      warnings: [`Invalid repository slug "${repo}". Expected OWNER/REPO.`],
      repository: null,
      environments: {}
    };
  }

  const warnings = [];
  const repository = {};
  const environments = {};

  const permissions = await requestJson(
    apiBaseUrl,
    `/repos/${owner}/${name}/actions/permissions`,
    token
  );
  if (permissions.ok) {
    repository.actionsPermissions = permissions.data;
  } else if (permissions.status !== 404) {
    warnings.push(`Could not fetch repository Actions permissions (${permissions.status}).`);
  }

  const workflowDefaults = await requestJson(
    apiBaseUrl,
    `/repos/${owner}/${name}/actions/permissions/workflow`,
    token
  );
  if (workflowDefaults.ok) {
    repository.workflowPermissions = workflowDefaults.data;
  } else if (workflowDefaults.status !== 404) {
    warnings.push(`Could not fetch default workflow permissions (${workflowDefaults.status}).`);
  }

  for (const environmentName of environmentNames) {
    const encoded = encodeURIComponent(environmentName);
    const detail = await requestJson(
      apiBaseUrl,
      `/repos/${owner}/${name}/environments/${encoded}`,
      token
    );
    if (!detail.ok) {
      environments[environmentName] = {
        exists: false,
        error: detail.status === 404 ? null : detail.error ?? `HTTP ${detail.status}`
      };
      if (detail.status !== 404) {
        warnings.push(`Could not fetch environment "${environmentName}" (${detail.status}).`);
      }
      continue;
    }

    const protectionRules = await requestJson(
      apiBaseUrl,
      `/repos/${owner}/${name}/environments/${encoded}/deployment_protection_rules`,
      token
    );

    const environment = detail.data;
    environments[environmentName] = {
      exists: true,
      protectionRules: Array.isArray(environment.protection_rules) ? environment.protection_rules : [],
      deploymentBranchPolicy: environment.deployment_branch_policy ?? null,
      protectionRulesApi:
        protectionRules.ok && protectionRules.data
          ? protectionRules.data.custom_deployment_protection_rules ?? []
          : [],
      htmlUrl: environment.html_url ?? null
    };
  }

  return {
    enabled: true,
    warnings,
    repository,
    environments
  };
}
