// Test environment factory and shared OAuth/MCP helpers.
import type { Env } from "../../src/config.js";
import { sha256b64url } from "../../src/crypto.js";
import worker, { OAuthStore } from "../../src/index.js";
import { bindDurableObject, type LocalDurableObjectBinding } from "./cloudflare-workers.js";

export const ISSUER = "https://dns.example.test";

export interface TestEnvBundle {
  env: Env;
  storeBinding: LocalDurableObjectBinding<OAuthStore>;
}

export function makeEnv(overrides: Partial<Env> = {}): Env {
  const storeBinding = bindDurableObject(OAuthStore);
  return {
    TENCENTCLOUD_SECRET_ID: "AKIDtestsecretid000000",
    TENCENTCLOUD_SECRET_KEY: "testsecretkey0000000000",
    OAUTH_PASSWORD: "correct horse battery staple",
    OAUTH_JWT_SECRET: "a-very-long-test-signing-secret-32chars!",
    OAUTH_STORE: storeBinding as unknown as DurableObjectNamespace<OAuthStore>,
    ...overrides,
  };
}

export function makeEnvWithStore(overrides: Partial<Env> = {}): TestEnvBundle {
  const storeBinding = bindDurableObject(OAuthStore);
  const env: Env = {
    TENCENTCLOUD_SECRET_ID: "AKIDtestsecretid000000",
    TENCENTCLOUD_SECRET_KEY: "testsecretkey0000000000",
    OAUTH_PASSWORD: "correct horse battery staple",
    OAUTH_JWT_SECRET: "a-very-long-test-signing-secret-32chars!",
    OAUTH_STORE: storeBinding as unknown as DurableObjectNamespace<OAuthStore>,
    ...overrides,
  };
  return { env, storeBinding };
}

export async function callWorker(
  env: Env,
  path: string,
  init: { method?: string; headers?: Record<string, string>; body?: string } = {}
): Promise<Response> {
  return worker.fetch(new Request(ISSUER + path, init), env);
}

export function extractCsrfToken(htmlBody: string): string {
  const match = /name="csrf_token"\s+value="([^"]+)"/.exec(htmlBody);
  if (!match) throw new Error("csrf_token hidden input not found in consent HTML");
  return match[1]!;
}

export async function authorizeAndMintToken(
  env: Env,
  options: {
    write?: boolean;
    authMethod?: "none" | "client_secret_post" | "client_secret_basic";
    redirectUri?: string;
    ip?: string;
    resource?: string;
  } = {}
): Promise<{
  clientId: string;
  clientSecret?: string;
  accessToken: string;
  refreshToken: string;
  scope: string;
}> {
  const redirectUri = options.redirectUri ?? "http://127.0.0.1:4321/callback";
  const ip = options.ip ?? "203.0.113.10";
  const regRes = await callWorker(env, "/register", {
    method: "POST",
    headers: { "Content-Type": "application/json", "CF-Connecting-IP": ip },
    body: JSON.stringify({
      client_name: "Test Client",
      redirect_uris: [redirectUri],
      token_endpoint_auth_method: options.authMethod ?? "none",
    }),
  });
  if (regRes.status !== 201) throw new Error(`DCR failed: ${regRes.status} ${await regRes.text()}`);
  const client = (await regRes.json()) as { client_id: string; client_secret?: string };

  const verifier = "v".repeat(48);
  const challenge = await sha256b64url(verifier);
  const qs = new URLSearchParams({
    response_type: "code",
    client_id: client.client_id,
    redirect_uri: redirectUri,
    code_challenge: challenge,
    code_challenge_method: "S256",
    state: "st-1",
    ...(options.resource ? { resource: options.resource } : {}),
  });

  const getRes = await callWorker(env, `/authorize?${qs.toString()}`, { method: "GET" });
  if (getRes.status !== 200) throw new Error(`GET /authorize failed: ${getRes.status}`);
  const csrfToken = extractCsrfToken(await getRes.text());

  const form = new URLSearchParams({
    csrf_token: csrfToken,
    password: env.OAUTH_PASSWORD ?? "",
    ...(options.write ? { write: "1" } : {}),
  });
  const postRes = await callWorker(env, `/authorize?${qs.toString()}`, {
    method: "POST",
    headers: {
      "Content-Type": "application/x-www-form-urlencoded",
      Origin: ISSUER,
      "CF-Connecting-IP": ip,
    },
    body: form.toString(),
  });
  if (postRes.status !== 302) throw new Error(`POST /authorize failed: ${postRes.status} ${await postRes.text()}`);
  const loc = new URL(postRes.headers.get("Location")!);
  const code = loc.searchParams.get("code")!;

  const tokenForm = new URLSearchParams({
    grant_type: "authorization_code",
    code,
    code_verifier: verifier,
    redirect_uri: redirectUri,
    ...(options.authMethod === "client_secret_basic" ? {} : { client_id: client.client_id }),
    ...(options.authMethod === "client_secret_post" && client.client_secret
      ? { client_secret: client.client_secret }
      : {}),
  });

  const headers: Record<string, string> = { "Content-Type": "application/x-www-form-urlencoded" };
  if (options.authMethod === "client_secret_basic" && client.client_secret) {
    headers.Authorization = "Basic " + btoa(`${client.client_id}:${client.client_secret}`);
  }

  const tokRes = await callWorker(env, "/token", {
    method: "POST",
    headers,
    body: tokenForm.toString(),
  });
  if (tokRes.status !== 200) throw new Error(`POST /token failed: ${tokRes.status} ${await tokRes.text()}`);
  const tok = (await tokRes.json()) as { access_token: string; refresh_token: string; scope: string };

  return {
    clientId: client.client_id,
    clientSecret: client.client_secret,
    accessToken: tok.access_token,
    refreshToken: tok.refresh_token,
    scope: tok.scope,
  };
}
