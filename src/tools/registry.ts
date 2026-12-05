// Unified registry of all 19 DNSPod MCP tools with scope filtering, destructive gates, and structured output wrapping.
import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { destructiveDomainOpsAllowed, writeAllowed, type Env } from "../config.js";
import { DnspodApiError, dnspodRequest } from "../dnspod/client.js";
import { SCOPE_READ, SCOPE_WRITE } from "../oauth/server.js";
import type { HomePageToolSummary } from "../pages.js";
import { analyticsTools } from "./analytics.js";
import { batchTools } from "./batch.js";
import { domainTools } from "./domain.js";
import { metaTools } from "./meta.js";
import { recordTools } from "./record.js";
import { ToolValidationError, type DnspodInvoker, type RegisteredToolSpec } from "./schemas.js";

export const ALL_TOOLS: readonly RegisteredToolSpec[] = [
  ...domainTools,
  ...recordTools,
  ...batchTools,
  ...analyticsTools,
  ...metaTools,
];

export const TOOL_SUMMARIES: HomePageToolSummary[] = ALL_TOOLS.map((t) => ({
  name: t.name,
  scope: t.scope,
  description: t.description,
  destructive: t.destructiveDomainOp === true || t.annotations.destructiveHint,
}));

export function isToolPermitted(tool: RegisteredToolSpec, env: Env, scopes: Set<string>): boolean {
  if (!scopes.has(SCOPE_READ)) return false;
  if (tool.scope === SCOPE_WRITE) {
    if (!scopes.has(SCOPE_WRITE) || !writeAllowed(env)) return false;
  }
  if (tool.destructiveDomainOp && !destructiveDomainOpsAllowed(env)) return false;
  return true;
}

export function registerAllowedTools(
  server: McpServer,
  env: Env,
  scopes: Set<string>,
  callApi: DnspodInvoker = dnspodRequest
): RegisteredToolSpec[] {
  const registered: RegisteredToolSpec[] = [];

  for (const tool of ALL_TOOLS) {
    if (!isToolPermitted(tool, env, scopes)) continue;
    registered.push(tool);

    server.registerTool(
      tool.name,
      {
        title: tool.title,
        description: tool.description,
        inputSchema: tool.inputSchema,
        annotations: tool.annotations,
      },
      async (args: Record<string, unknown>) => {
        try {
          const result = await tool.execute(args, { env, callApi });
          return {
            content: [{ type: "text" as const, text: result.summary }],
            structuredContent: result.data,
          };
        } catch (err) {
          if (err instanceof ToolValidationError) {
            return {
              isError: true,
              content: [{ type: "text" as const, text: `[${err.code}] ${err.message}` }],
            };
          }
          if (err instanceof DnspodApiError) {
            const suffix = err.requestId ? ` (RequestId: ${err.requestId})` : "";
            return {
              isError: true,
              content: [{ type: "text" as const, text: `[${err.code}] ${err.message}${suffix}` }],
            };
          }
          const message = err instanceof Error ? err.message : String(err);
          return {
            isError: true,
            content: [{ type: "text" as const, text: `[INTERNAL_ERROR] ${message}` }],
          };
        }
      }
    );
  }

  return registered;
}
