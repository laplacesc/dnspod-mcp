/**
 * DNSPod Remote MCP Server on Cloudflare Workers
 * - Stateless MCP Streamable HTTP via @modelcontextprotocol/sdk + Zod
 * - Self-hosted OAuth 2.1 (DCR, PKCE S256, CSRF nonce, RFC 8707 resource, rotating refresh tokens) on OAuthStore SQLite DO
 * - 19 semantic DNSPod tools with two-layer destructive operation guards
 */
import { allowedOrigins, configError, type Env } from "./config.js";
import { CORS, NO_STORE, PUBLIC_CACHE, html, json, methodNotAllowed } from "./http.js";
import { MCP_PROTOCOL_VERSIONS, SERVER_INFO, handleMcpPost } from "./mcp/server.js";
import {
  authServerMetadata,
  authenticate,
  authorize,
  protectedResourceMetadata,
  register,
  revoke,
  token,
  unauthorized,
} from "./oauth/server.js";
import { homePage } from "./pages.js";
import { ALL_TOOLS, TOOL_SUMMARIES } from "./tools/registry.js";

export { OAuthStore } from "./store.js";

function isOriginAllowed(origin: string | null, issuer: string, env: Env): boolean {
  if (origin === null) return true;
  if (origin === issuer) return true;
  const allowlist = allowedOrigins(env);
  if (allowlist.includes("*")) return true;
  return allowlist.includes(origin);
}

async function handleMcpEndpoint(request: Request, env: Env, issuer: string): Promise<Response> {
  if (!isOriginAllowed(request.headers.get("Origin"), issuer, env)) {
    return json({ error: "Origin not allowed" }, 403, { ...CORS, ...NO_STORE });
  }
  const scopes = await authenticate(request, env, issuer);
  if (!scopes) return unauthorized(issuer);
  return handleMcpPost(request, env, scopes);
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);
    const path = url.pathname.replace(/\/+$/, "") || "/";
    const issuer = url.origin;
    const method = request.method;

    if (method === "OPTIONS") return new Response(null, { status: 204, headers: CORS });

    switch (path) {
      case "/":
        return method === "GET"
          ? html(homePage(issuer, SERVER_INFO, TOOL_SUMMARIES), 200, PUBLIC_CACHE)
          : methodNotAllowed("GET");
      case "/health": {
        const problem = configError(env);
        return json(
          {
            ok: !problem,
            ...(problem ? { error: "Server configuration incomplete" } : {}),
            server: SERVER_INFO.name,
            version: SERVER_INFO.version,
            protocol: MCP_PROTOCOL_VERSIONS,
            tools: ALL_TOOLS.length,
          },
          200,
          { ...CORS, ...NO_STORE }
        );
      }
      case "/.well-known/oauth-authorization-server":
        return method === "GET"
          ? json(authServerMetadata(issuer), 200, { ...CORS, ...PUBLIC_CACHE })
          : methodNotAllowed("GET");
      case "/.well-known/oauth-protected-resource":
      case "/.well-known/oauth-protected-resource/mcp":
        return method === "GET"
          ? json(protectedResourceMetadata(issuer), 200, { ...CORS, ...PUBLIC_CACHE })
          : methodNotAllowed("GET");
    }

    const routes: Record<string, [string, () => Promise<Response>]> = {
      "/register": ["POST", () => register(request, env)],
      "/authorize": ["GET, POST", () => authorize(request, env, url, issuer)],
      "/token": ["POST", () => token(request, env, issuer)],
      "/revoke": ["POST", () => revoke(request, env)],
      "/mcp": ["POST", () => handleMcpEndpoint(request, env, issuer)],
    };

    const route = routes[path];
    if (!route) return json({ error: "Not found" }, 404, CORS);
    if (!route[0].split(", ").includes(method)) return methodNotAllowed(route[0]);

    const problem = configError(env);
    if (problem) {
      console.error("dnspod-mcp misconfigured:", problem);
      return json(
        { error: "server_error", error_description: "Server is not configured; see /health" },
        503,
        { ...CORS, ...NO_STORE }
      );
    }

    try {
      return await route[1]();
    } catch (err) {
      console.error(path, err);
      return json({ error: "server_error" }, 500, { ...CORS, ...NO_STORE });
    }
  },
};
