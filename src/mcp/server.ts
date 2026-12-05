// Stateless MCP Streamable HTTP endpoint built on @modelcontextprotocol/sdk.
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { WebStandardStreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/webStandardStreamableHttp.js";
import type { Env } from "../config.js";
import { CORS, NO_STORE } from "../http.js";
import { registerAllowedTools } from "../tools/registry.js";
import type { DnspodInvoker } from "../tools/schemas.js";

export const SERVER_INFO = {
  name: "dnspod-mcp",
  version: "1.0.0",
} as const;

export const MCP_PROTOCOL_VERSIONS = ["2025-11-25", "2025-06-18", "2025-03-26"] as const;
const MAX_MCP_BODY_BYTES = 256 * 1024;

// Normalizes Accept header for stateless JSON-only mode:
// - If client accepts `application/json`, wildcard, or omits `Accept`, ensures SDK's dual-Accept check passes.
// - If client explicitly rejects JSON (e.g. `Accept: text/html`), passes through so SDK returns 406.
function normalizeStatelessAccept(request: Request): Request {
  const accept = request.headers.get("Accept");
  const acceptsJson =
    !accept ||
    accept.includes("application/json") ||
    accept.includes("*/*") ||
    accept.includes("application/*");
  if (!acceptsJson || (accept && accept.includes("application/json") && accept.includes("text/event-stream"))) {
    return request;
  }
  const headers = new Headers(request.headers);
  headers.set("Accept", "application/json, text/event-stream");
  return new Request(request, { headers });
}

export async function handleMcpPost(
  request: Request,
  env: Env,
  scopes: Set<string>,
  callApi?: DnspodInvoker
): Promise<Response> {
  const server = new McpServer(SERVER_INFO);
  registerAllowedTools(server, env, scopes, callApi);

  const transport = new WebStandardStreamableHTTPServerTransport({
    sessionIdGenerator: undefined,
    enableJsonResponse: true,
    maxRequestBodySize: MAX_MCP_BODY_BYTES,
  });

  await server.connect(transport);
  try {
    const sdkResponse = await transport.handleRequest(normalizeStatelessAccept(request));
    const headers = new Headers(sdkResponse.headers);
    for (const [k, v] of Object.entries(CORS)) headers.set(k, v);
    for (const [k, v] of Object.entries(NO_STORE)) headers.set(k, v);
    headers.set("X-Content-Type-Options", "nosniff");
    return new Response(sdkResponse.body, {
      status: sdkResponse.status,
      statusText: sdkResponse.statusText,
      headers,
    });
  } finally {
    await server.close().catch(() => {});
  }
}
