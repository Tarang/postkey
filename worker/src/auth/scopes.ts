import { ALLOWED_AGENT_SCOPES, PostkeyError, type AgentScope } from "../types.js";

const ALLOWED_SCOPE_SET = new Set<string>(ALLOWED_AGENT_SCOPES);

/**
 * Forbidden scope prefixes/names that MUST NEVER be granted to any agent, OAuth client, or static token.
 */
const FORBIDDEN_PATTERNS = [
  /sign/i,
  /approve/i,
  /policy/i,
  /register/i,
  /vault/i,
  /admin/i,
  /device/i,
  /freeze/i,
  /key/i,
  /recovery/i,
  /\*/,
];

export function validateAndNormalizeScopes(rawScopes: string | string[]): AgentScope[] {
  const list = Array.isArray(rawScopes)
    ? rawScopes.flatMap((s) => s.split(/\s+/))
    : rawScopes.split(/\s+/);

  const normalized: AgentScope[] = [];
  const seen = new Set<string>();

  for (const item of list) {
    const scope = item.trim();
    if (!scope) continue;

    for (const pattern of FORBIDDEN_PATTERNS) {
      if (pattern.test(scope)) {
        throw new PostkeyError(
          400,
          "INVALID_SCOPE",
          `Scope "${scope}" is strictly prohibited for agents (signing/approve/policy/register/vault scopes never exist)`
        );
      }
    }

    if (!ALLOWED_SCOPE_SET.has(scope)) {
      throw new PostkeyError(
        400,
        "INVALID_SCOPE",
        `Unknown or disallowed scope "${scope}". Allowed scopes: ${ALLOWED_AGENT_SCOPES.join(", ")}`
      );
    }

    if (!seen.has(scope)) {
      seen.add(scope);
      normalized.push(scope as AgentScope);
    }
  }

  if (normalized.length === 0) {
    throw new PostkeyError(400, "INVALID_SCOPE", "At least one valid agent scope is required");
  }

  return normalized;
}

export function hasScope(scopes: readonly AgentScope[], required: AgentScope): boolean {
  return scopes.includes(required);
}

export function requireScope(scopes: readonly AgentScope[], required: AgentScope): void {
  if (!hasScope(scopes, required)) {
    throw new PostkeyError(
      403,
      "INSUFFICIENT_SCOPE",
      `Missing required scope "${required}"`
    );
  }
}
