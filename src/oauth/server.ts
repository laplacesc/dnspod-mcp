// OAuth 2.1 authorization server: DCR (bounded capacity), PKCE S256, CSRF-protected consent,
// RFC 8707 resource validation, HS256 JWT access tokens, rotating refresh tokens with reuse revocation.
import { writeAllowed, type Env } from "../config.js";
import { randomToken, safeEqual, sha256Hex, sha256b64url, signJwt, verifyJwt } from "../crypto.js";
import { CORS, NO_STORE, PayloadTooLargeError, clientNetwork, html, json, readForm, readJson } from "../http.js";
import { consentPage, errorPage } from "../pages.js";
import type {
  AuthMethod,
  ClientRecord,
  CodeRecord,
  NonceRecord,
  OAuthStore,
  RateLimitRule,
} from "../store.js";

const ACCESS_TTL = 3600;
const REFRESH_TTL = 30 * 24 * 3600;
const CODE_TTL = 300;
const NONCE_TTL = 600;
const CLIENT_TTL = 90 * 24 * 3600;
const MAX_FORM_BYTES = 16 * 1024;
export const MAX_DCR_CLIENTS = 200;

export const SCOPE_READ = "mcp:read";
export const SCOPE_WRITE = "mcp:write";
export const SCOPES = [SCOPE_READ, SCOPE_WRITE] as const;

const AUTH_METHODS = ["none", "client_secret_post", "client_secret_basic"] as const;
const PKCE_RE = /^[A-Za-z0-9._~-]{43,128}$/;
const BLOCKED_SCHEMES: Record<string, true> = {
  "javascript:": true,
  "data:": true,
  "file:": true,
  "vbscript:": true,
  "blob:": true,
  "about:": true,
};
const LOOPBACK: Record<string, true> = {
  localhost: true,
  "127.0.0.1": true,
  "[::1]": true,
};


function passwordLimits(net: string): RateLimitRule[] {
  return [
    { key: "pw:net:" + net, limit: 5, window: 900 },
    { key: "pw:all", limit: 200, window: 3600 },
  ];
}

function registerLimits(net: string): RateLimitRule[] {
  return [
    { key: "reg:net:" + net, limit: 10, window: 3600 },
    { key: "reg:all", limit: 1000, window: 86400 },
  ];
}

function getStore(env: Env): DurableObjectStub<OAuthStore> {
  return env.OAUTH_STORE.get(env.OAUTH_STORE.idFromName("oauth"));
}

function normalizeResource(raw: string): string {
  return raw.trim().replace(/\/+$/, "");
}

function tokenError(
  error: string,
  description?: string,
  status = 400,
  headers: Record<string, string> = {}
): Response {
  const payload = description ? { error, error_description: description } : { error };
  return json(payload, status, { ...CORS, ...NO_STORE, ...headers });
}

async function secretGeneration(env: Env): Promise<string> {
  return (await sha256Hex("gen:" + (env.OAUTH_JWT_SECRET ?? ""))).slice(0, 16);
}

export function authServerMetadata(issuer: string): Record<string, unknown> {
  return {
    issuer,
    authorization_endpoint: issuer + "/authorize",
    token_endpoint: issuer + "/token",
    registration_endpoint: issuer + "/register",
    revocation_endpoint: issuer + "/revoke",
    response_types_supported: ["code"],
    grant_types_supported: ["authorization_code", "refresh_token"],
    code_challenge_methods_supported: ["S256"],
    token_endpoint_auth_methods_supported: [...AUTH_METHODS],
    scopes_supported: [...SCOPES],
    authorization_response_iss_parameter_supported: true,
  };
}

export function protectedResourceMetadata(issuer: string): Record<string, unknown> {
  return {
    resource: issuer + "/mcp",
    authorization_servers: [issuer],
    bearer_methods_supported: ["header"],
    scopes_supported: [...SCOPES],
  };
}

/** Verifies the Bearer access token for the MCP resource. Returns effective scopes, or null. */
export async function authenticate(request: Request, env: Env, issuer: string): Promise<Set<string> | null> {
  const match = /^Bearer\s+(\S+)$/i.exec(request.headers.get("Authorization") ?? "");
  if (!match || !env.OAUTH_JWT_SECRET) return null;
  const payload = await verifyJwt(match[1]!, env.OAUTH_JWT_SECRET, { iss: issuer, aud: issuer + "/mcp" });
  if (!payload) return null;
  const scopes = new Set(payload.scope.split(" ").filter(Boolean));
  if (!scopes.has(SCOPE_READ)) return null;
  if (!writeAllowed(env)) scopes.delete(SCOPE_WRITE);
  return scopes;
}

export function unauthorized(issuer: string): Response {
  return json({ error: "invalid_token", error_description: "Authentication required" }, 401, {
    ...CORS,
    ...NO_STORE,
    "WWW-Authenticate": `Bearer resource_metadata="${issuer}/.well-known/oauth-protected-resource/mcp", scope="${SCOPES.join(" ")}"`,
  });
}

// ---------- dynamic client registration (RFC 7591) ----------

function checkRedirectUri(raw: string): string | null {
  let u: URL;
  try {
    u = new URL(raw);
  } catch {
    return "redirect_uris must be absolute URLs";
  }
  if (u.hash || raw.includes("#")) return "redirect_uris must not contain a fragment";
  if (BLOCKED_SCHEMES[u.protocol]) return `redirect_uri scheme ${u.protocol} is not allowed`;
  if (u.protocol === "http:" && !LOOPBACK[u.hostname]) {
    return "http redirect_uris are only allowed for loopback hosts";
  }
  return null;
}
export async function register(request: Request, env: Env, maxClients = MAX_DCR_CLIENTS): Promise<Response> {
  const net = clientNetwork(request);
  const db = getStore(env);
  const wait = await db.hit(registerLimits(net));
  if (wait > 0) {
    return tokenError("temporarily_unavailable", "Too many registrations, retry later", 429, {
      "Retry-After": String(wait),
    });
  }

  let body: unknown;
  try {
    body = await readJson(request, MAX_FORM_BYTES);
  } catch (err) {
    if (err instanceof PayloadTooLargeError) {
      return tokenError("invalid_client_metadata", "Request body exceeds 16 KiB limit", 413);
    }
    return tokenError("invalid_client_metadata", "Body must be a valid JSON object");
  }
  if (body === null || typeof body !== "object" || Array.isArray(body)) {
    return tokenError("invalid_client_metadata", "Body must be a JSON object");
  }
  const data = body as Record<string, unknown>;

  const redirectUris = data.redirect_uris;
  if (
    !Array.isArray(redirectUris) ||
    redirectUris.length === 0 ||
    redirectUris.length > 10 ||
    !redirectUris.every((u): u is string => typeof u === "string" && u.length <= 2048)
  ) {
    return tokenError("invalid_redirect_uri", "redirect_uris must be a non-empty array of at most 10 URLs");
  }
  for (const uri of redirectUris) {
    const problem = checkRedirectUri(uri);
    if (problem) return tokenError("invalid_redirect_uri", problem);
  }

  const authMethod = (data.token_endpoint_auth_method ?? "none") as string;
  if (!AUTH_METHODS.includes(authMethod as AuthMethod)) {
    return tokenError("invalid_client_metadata", "token_endpoint_auth_method must be one of " + AUTH_METHODS.join(", "));
  }
  const grantTypes = data.grant_types ?? ["authorization_code", "refresh_token"];
  if (
    !Array.isArray(grantTypes) ||
    !grantTypes.includes("authorization_code") ||
    grantTypes.some((g) => g !== "authorization_code" && g !== "refresh_token")
  ) {
    return tokenError(
      "invalid_client_metadata",
      "grant_types must include authorization_code and may only add refresh_token"
    );
  }
  const responseTypes = data.response_types ?? ["code"];
  if (!Array.isArray(responseTypes) || responseTypes.length !== 1 || responseTypes[0] !== "code") {
    return tokenError("invalid_client_metadata", 'response_types must be ["code"]');
  }

  const clientName =
    typeof data.client_name === "string" && data.client_name.trim()
      ? data.client_name.trim().slice(0, 100)
      : "MCP Client";
  const clientId = randomToken(16);
  const clientSecret = authMethod === "none" ? null : randomToken(32);
  const issuedAt = Math.floor(Date.now() / 1000);

  const clientRecord: ClientRecord = {
    client_name: clientName,
    redirect_uris: redirectUris,
    token_endpoint_auth_method: authMethod as AuthMethod,
    grant_types: grantTypes as string[],
    secret_hash: clientSecret ? await sha256Hex(clientSecret) : null,
  };

  const stored = await db.putClient(clientId, clientRecord, CLIENT_TTL, maxClients);
  if (!stored) {
    return tokenError("temporarily_unavailable", "Registered client capacity limit reached", 429);
  }

  return json(
    {
      client_id: clientId,
      ...(clientSecret ? { client_secret: clientSecret, client_secret_expires_at: 0 } : {}),
      client_id_issued_at: issuedAt,
      client_name: clientName,
      redirect_uris: redirectUris,
      token_endpoint_auth_method: authMethod,
      grant_types: grantTypes,
      response_types: ["code"],
    },
    201,
    { ...CORS, ...NO_STORE }
  );
}

// ---------- authorization endpoint ----------

interface ParsedAuthorizeRequest {
  client: ClientRecord;
  clientId: string;
  redirectUri: string;
  state: string | null;
  challenge: string;
  resource: string;
  writeRequested: boolean;
}

type ParseAuthorizeResult =
  | { page: string }
  | { redirect: string }
  | { request: ParsedAuthorizeRequest };

async function parseAuthorizeRequest(url: URL, env: Env, issuer: string): Promise<ParseAuthorizeResult> {
  const q = url.searchParams;
  const clientId = q.get("client_id");
  const redirectUri = q.get("redirect_uri");
  if (!clientId || !redirectUri) return { page: "缺少 client_id 或 redirect_uri。" };

  const client = await getStore(env).getClient(clientId);
  if (!client) return { page: "未知的 client_id，请让客户端重新注册。" };
  if (!client.redirect_uris.includes(redirectUri)) return { page: "redirect_uri 未在该客户端登记。" };

  const state = q.get("state");
  const back = (error: string, description: string): ParseAuthorizeResult => {
    const u = new URL(redirectUri);
    u.searchParams.set("error", error);
    u.searchParams.set("error_description", description);
    if (state !== null) u.searchParams.set("state", state);
    u.searchParams.set("iss", issuer);
    return { redirect: u.toString() };
  };

  if (q.get("response_type") !== "code") return back("unsupported_response_type", "response_type must be code");
  const challenge = q.get("code_challenge");
  if (!challenge || !PKCE_RE.test(challenge) || q.get("code_challenge_method") !== "S256") {
    return back("invalid_request", "PKCE with code_challenge_method=S256 is required");
  }

  const expectedResource = issuer + "/mcp";
  const rawResource = q.get("resource");
  if (rawResource !== null && normalizeResource(rawResource) !== expectedResource) {
    return back("invalid_target", "Unknown resource");
  }

  const requested = (q.get("scope") ?? "").split(" ").filter(Boolean);
  const writeRequested = requested.length === 0 || requested.includes(SCOPE_WRITE) || requested.includes("mcp");
  return {
    request: {
      client,
      clientId,
      redirectUri,
      state,
      challenge,
      resource: expectedResource,
      writeRequested,
    },
  };
}

async function issueCsrfNonce(db: DurableObjectStub<OAuthStore>, req: ParsedAuthorizeRequest): Promise<string> {
  const csrfToken = randomToken(24);
  const nonceRecord: NonceRecord = {
    client_id: req.clientId,
    redirect_uri: req.redirectUri,
    challenge: req.challenge,
    state: req.state,
    resource: req.resource,
  };
  await db.put("nonce:" + (await sha256Hex(csrfToken)), nonceRecord, NONCE_TTL);
  return csrfToken;
}

export async function authorize(request: Request, env: Env, url: URL, issuer: string): Promise<Response> {
  const parsed = await parseAuthorizeRequest(url, env, issuer);
  if ("page" in parsed) return html(errorPage(parsed.page), 400, NO_STORE);
  if ("redirect" in parsed) return Response.redirect(parsed.redirect, 302);

  const req = parsed.request;
  const db = getStore(env);
  const allowWrite = writeAllowed(env);

  const renderConsent = async (error: string, status: number, extra: Record<string, string> = {}): Promise<Response> => {
    const csrfToken = await issueCsrfNonce(db, req);
    return html(
      consentPage({
        action: "/authorize?" + url.searchParams.toString(),
        csrfToken,
        clientName: req.client.client_name,
        redirectUri: req.redirectUri,
        allowWrite,
        writeRequested: req.writeRequested,
        error,
      }),
      status,
      { ...NO_STORE, ...extra }
    );
  };

  if (request.method === "GET") return renderConsent("", 200);

  // Cross-site Origin check (browsers always send Origin on form POSTs).
  const origin = request.headers.get("Origin");
  if (origin !== null && origin !== issuer) {
    return html(errorPage("请求来源无效，请从授权页面重新发起提交。"), 403, NO_STORE);
  }

  let form: Record<string, string>;
  try {
    form = await readForm(request, MAX_FORM_BYTES);
  } catch (err) {
    if (err instanceof PayloadTooLargeError) {
      return html(errorPage("提交数据过大。"), 413, NO_STORE);
    }
    return renderConsent("无效的表单提交。", 400);
  }

  // Single-use bound CSRF nonce validation BEFORE password / code logic.
  const csrfToken = form.csrf_token;
  if (typeof csrfToken !== "string" || !csrfToken) {
    return html(errorPage("缺少 CSRF 校验令牌，请刷新授权页后重试。"), 403, NO_STORE);
  }
  const nonce = await db.takeNonce(await sha256Hex(csrfToken));
  if (
    !nonce ||
    nonce.client_id !== req.clientId ||
    nonce.redirect_uri !== req.redirectUri ||
    nonce.challenge !== req.challenge ||
    nonce.state !== req.state ||
    nonce.resource !== req.resource
  ) {
    return html(errorPage("CSRF 校验令牌无效或已过期，请刷新授权页后重试。"), 403, NO_STORE);
  }

  // Count every password attempt before comparing so concurrent guesses cannot bypass rate limits.
  const wait = await db.hit(passwordLimits(clientNetwork(request)));
  if (wait > 0) {
    return renderConsent(`尝试次数过多，请 ${Math.ceil(wait / 60)} 分钟后再试。`, 429, {
      "Retry-After": String(wait),
    });
  }

  const password = form.password;
  if (typeof password !== "string" || !(await safeEqual(password, env.OAUTH_PASSWORD ?? ""))) {
    return renderConsent("密码错误。", 401);
  }

  const scope = allowWrite && form.write === "1" ? `${SCOPE_READ} ${SCOPE_WRITE}` : SCOPE_READ;
  const code = randomToken(32);
  const codeRecord: CodeRecord = {
    client_id: req.clientId,
    redirect_uri: req.redirectUri,
    challenge: req.challenge,
    scope,
    resource: req.resource,
  };
  await db.put("code:" + (await sha256Hex(code)), codeRecord, CODE_TTL);
  await db.touch("client:" + req.clientId, CLIENT_TTL);

  const target = new URL(req.redirectUri);
  target.searchParams.set("code", code);
  if (req.state !== null) target.searchParams.set("state", req.state);
  target.searchParams.set("iss", issuer);
  return new Response(null, { status: 302, headers: { Location: target.toString(), ...NO_STORE } });
}

// ---------- token & revocation endpoints ----------

async function readParams(request: Request): Promise<Record<string, string>> {
  const ct = request.headers.get("Content-Type") ?? "";
  if (!ct.includes("application/json")) return readForm(request, MAX_FORM_BYTES);
  const body = await readJson(request, MAX_FORM_BYTES);
  if (body === null || typeof body !== "object" || Array.isArray(body)) {
    throw new TypeError("body must be a JSON object");
  }
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(body as Record<string, unknown>)) {
    if (typeof v === "string") out[k] = v;
  }
  return out;
}

async function authenticateClient(
  request: Request,
  params: Record<string, string>,
  db: DurableObjectStub<OAuthStore>
): Promise<{ clientId: string; client: ClientRecord } | { error: Response }> {
  let clientId = params.client_id;
  let secret = params.client_secret;
  const basic = /^Basic (.+)$/i.exec(request.headers.get("Authorization") ?? "");
  if (basic) {
    try {
      const decoded = atob(basic[1]!);
      const sep = decoded.indexOf(":");
      if (sep < 0) throw new Error("missing colon");
      clientId = decodeURIComponent(decoded.slice(0, sep));
      secret = decodeURIComponent(decoded.slice(sep + 1));
    } catch {
      return { error: tokenError("invalid_client", "Malformed Basic credentials", 401) };
    }
  }
  if (!clientId) return { error: tokenError("invalid_client", "client_id is required", 401) };
  const client = await db.getClient(clientId);
  if (!client) return { error: tokenError("invalid_client", "Unknown client", 401) };
  if (client.secret_hash) {
    if (typeof secret !== "string" || !(await safeEqual(await sha256Hex(secret), client.secret_hash))) {
      return { error: tokenError("invalid_client", "Client authentication failed", 401) };
    }
  }
  return { clientId, client };
}

async function issueTokens(
  env: Env,
  db: DurableObjectStub<OAuthStore>,
  issuer: string,
  clientId: string,
  scope: string,
  resource: string,
  family = randomToken(16)
): Promise<Response> {
  const t = Math.floor(Date.now() / 1000);
  const accessToken = await signJwt(
    {
      iss: issuer,
      aud: resource,
      sub: "owner",
      client_id: clientId,
      scope,
      iat: t,
      exp: t + ACCESS_TTL,
      jti: randomToken(12),
    },
    env.OAUTH_JWT_SECRET!
  );
  const refreshToken = randomToken(32);
  await db.putRefresh(
    await sha256Hex(refreshToken),
    { client_id: clientId, scope, gen: await secretGeneration(env), family, resource },
    REFRESH_TTL
  );
  await db.touch("client:" + clientId, CLIENT_TTL);
  return json(
    { access_token: accessToken, token_type: "Bearer", expires_in: ACCESS_TTL, refresh_token: refreshToken, scope },
    200,
    { ...CORS, ...NO_STORE }
  );
}

export async function token(request: Request, env: Env, issuer: string): Promise<Response> {
  let params: Record<string, string>;
  try {
    params = await readParams(request);
  } catch (err) {
    if (err instanceof PayloadTooLargeError) {
      return tokenError("invalid_request", "Request body exceeds 16 KiB limit", 413);
    }
    return tokenError("invalid_request", "Malformed request body");
  }

  const db = getStore(env);
  const auth = await authenticateClient(request, params, db);
  if ("error" in auth) return auth.error;
  const { clientId, client } = auth;

  if (params.grant_type !== "authorization_code" && params.grant_type !== "refresh_token") {
    return tokenError("unsupported_grant_type", params.grant_type ? undefined : "grant_type is required");
  }
  if (!client.grant_types.includes(params.grant_type)) {
    return tokenError("unauthorized_client", "Grant type not allowed for this client");
  }

  const expectedResource = issuer + "/mcp";
  const requestedResource = params.resource !== undefined ? normalizeResource(params.resource) : null;
  if (requestedResource !== null && requestedResource !== expectedResource) {
    return tokenError("invalid_target", "Resource does not match this MCP server");
  }

  if (params.grant_type === "authorization_code") {
    if (!params.code || !params.code_verifier || !params.redirect_uri) {
      return tokenError("invalid_request", "code, code_verifier and redirect_uri are required");
    }
    const rec = await db.takeCode(await sha256Hex(params.code));
    if (!rec || rec.client_id !== clientId) {
      return tokenError("invalid_grant", "Invalid or expired authorization code");
    }
    if (params.redirect_uri !== rec.redirect_uri) {
      return tokenError("invalid_grant", "redirect_uri mismatch");
    }
    if (requestedResource !== null && requestedResource !== rec.resource) {
      return tokenError("invalid_target", "Resource does not match the authorization grant");
    }
    if (
      !PKCE_RE.test(params.code_verifier) ||
      !(await safeEqual(await sha256b64url(params.code_verifier), rec.challenge))
    ) {
      return tokenError("invalid_grant", "PKCE verification failed");
    }
    const scope = writeAllowed(env) ? rec.scope : SCOPE_READ;
    return issueTokens(env, db, issuer, clientId, scope, rec.resource);
  }

  if (!params.refresh_token) return tokenError("invalid_request", "refresh_token is required");
  const hash = await sha256Hex(params.refresh_token);
  const requested = (params.scope ?? "").split(" ").filter((s) => s && s !== "mcp");
  const exceeds = (granted: string): boolean =>
    requested.length > 0 && (!requested.includes(SCOPE_READ) || requested.some((s) => !granted.split(" ").includes(s)));

  // Pre-check resource & scope on an owned live refresh token so bad requests do not destroy a valid grant.
  const live = await db.getLiveRefresh(hash);
  if (live && live.client_id === clientId) {
    const boundResource = live.resource ?? expectedResource;
    if (requestedResource !== null && requestedResource !== boundResource) {
      return tokenError("invalid_target", "Resource does not match the refresh token grant");
    }
    if (exceeds(live.scope)) {
      return tokenError("invalid_scope", "Requested scope exceeds the original grant");
    }
  }

  // Ownership check happens atomically inside consumeRefresh BEFORE deletion; replay revokes whole family.
  const rec = await db.consumeRefresh(hash, clientId, REFRESH_TTL);
  if (!rec || rec.gen !== (await secretGeneration(env)) || exceeds(rec.scope)) {
    return tokenError("invalid_grant", "Invalid or expired refresh token");
  }
  const boundResource = rec.resource ?? expectedResource;
  if (requestedResource !== null && requestedResource !== boundResource) {
    return tokenError("invalid_target", "Resource does not match the refresh token grant");
  }

  let scope = requested.length > 0 ? requested.join(" ") : rec.scope;
  if (!writeAllowed(env)) scope = SCOPE_READ;
  return issueTokens(env, db, issuer, clientId, scope, boundResource, rec.family);
}

/** RFC 7009. Revokes a live or already-rotated refresh token's entire family for the authenticated client. */
export async function revoke(request: Request, env: Env): Promise<Response> {
  let params: Record<string, string>;
  try {
    params = await readParams(request);
  } catch (err) {
    if (err instanceof PayloadTooLargeError) {
      return tokenError("invalid_request", "Request body exceeds 16 KiB limit", 413);
    }
    return tokenError("invalid_request", "Malformed request body");
  }
  const db = getStore(env);
  const auth = await authenticateClient(request, params, db);
  if ("error" in auth) return auth.error;
  if (params.token && params.token_type_hint !== "access_token") {
    await db.revokeRefresh(await sha256Hex(params.token), auth.clientId);
  }
  return new Response(null, { status: 200, headers: { ...CORS, ...NO_STORE } });
}
