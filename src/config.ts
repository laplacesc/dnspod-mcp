import type { OAuthStore } from "./store.js";

export interface Env {
  OAUTH_STORE: DurableObjectNamespace<OAuthStore>;
  OAUTH_PASSWORD?: string;
  OAUTH_JWT_SECRET?: string;
  TENCENTCLOUD_SECRET_ID?: string;
  TENCENTCLOUD_SECRET_KEY?: string;
  TENCENTCLOUD_REGION?: string;
  READ_ONLY?: string;
  ALLOW_DESTRUCTIVE_DOMAIN_OPS?: string;
  ALLOWED_ORIGINS?: string;
  MCP_ALLOWED_ORIGINS?: string;
}

export const MIN_PASSWORD_LENGTH = 12;
export const MIN_JWT_SECRET_LENGTH = 32;

export function isPlaceholder(value: string | undefined): boolean {
  const trimmed = (value ?? "").trim();
  if (!trimmed) return true;
  return trimmed.toUpperCase().includes("CHANGE_ME");
}

/**
 * Returns a description of the first missing, placeholder, or weak configuration value,
 * or null when the Worker is ready to serve OAuth & MCP requests.
 */
export function configError(env: Env): string | null {
  if (!env.OAUTH_STORE) return "OAUTH_STORE Durable Object binding is missing";

  const password = (env.OAUTH_PASSWORD ?? "").trim();
  if (isPlaceholder(password)) return "OAUTH_PASSWORD is not configured or still uses a CHANGE_ME placeholder";
  if (password.length < MIN_PASSWORD_LENGTH) return `OAUTH_PASSWORD must be at least ${MIN_PASSWORD_LENGTH} characters`;

  const jwtSecret = (env.OAUTH_JWT_SECRET ?? "").trim();
  if (isPlaceholder(jwtSecret)) return "OAUTH_JWT_SECRET is not configured or still uses a CHANGE_ME placeholder";
  if (jwtSecret.length < MIN_JWT_SECRET_LENGTH) return `OAUTH_JWT_SECRET must be at least ${MIN_JWT_SECRET_LENGTH} characters`;

  if (isPlaceholder(env.TENCENTCLOUD_SECRET_ID)) {
    return "TENCENTCLOUD_SECRET_ID is not configured or still uses a CHANGE_ME placeholder";
  }
  if (isPlaceholder(env.TENCENTCLOUD_SECRET_KEY)) {
    return "TENCENTCLOUD_SECRET_KEY is not configured or still uses a CHANGE_ME placeholder";
  }

  return null;
}

/** Fail closed: anything other than unset / "" / "false" means read-only. */
export function writeAllowed(env: Env): boolean {
  const val = String(env.READ_ONLY ?? "").trim().toLowerCase();
  return val === "" || val === "false";
}

/** Opt-in gate for destructive domain operations such as delete_domain. */
export function destructiveDomainOpsAllowed(env: Env): boolean {
  return String(env.ALLOW_DESTRUCTIVE_DOMAIN_OPS ?? "").trim().toLowerCase() === "true";
}

/** Parses optional comma-separated browser Origin allowlist. */
export function allowedOrigins(env: Env): string[] {
  const raw = env.ALLOWED_ORIGINS ?? env.MCP_ALLOWED_ORIGINS ?? "";
  return raw
    .split(",")
    .map((o) => o.trim())
    .filter(Boolean);
}
