import assert from "node:assert/strict";
import { describe, it } from "node:test";
import type { Env } from "../src/config.js";
import { DnspodApiError } from "../src/dnspod/client.js";
import type { TencentResponseBase } from "../src/dnspod/types.js";
import { handleMcpPost } from "../src/mcp/server.js";
import { ALL_TOOLS } from "../src/tools/registry.js";
import type { DnspodInvoker } from "../src/tools/schemas.js";
import { ISSUER, authorizeAndMintToken, callWorker, makeEnv } from "./support/env.js";

interface RecordedApiCall {
  action: string;
  payload: Record<string, unknown>;
}

function makeMockApi(handler: (action: string, payload: Record<string, unknown>) => unknown): {
  calls: RecordedApiCall[];
  callApi: DnspodInvoker;
} {
  const calls: RecordedApiCall[] = [];
  const callApi: DnspodInvoker = async <T extends TencentResponseBase>(
    _env: Env,
    action: string,
    payload: Record<string, unknown> = {}
  ): Promise<T> => {
    calls.push({ action, payload });
    return handler(action, payload) as T;
  };
  return { calls, callApi };
}

async function mcpRpc(
  env: Env,
  scopes: Set<string>,
  body: Record<string, unknown>,
  callApi?: DnspodInvoker,
  headers: Record<string, string> = {}
): Promise<{ status: number; json: Record<string, any> }> {
  const req = new Request(ISSUER + "/mcp", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Accept: "application/json",
      ...headers,
    },
    body: JSON.stringify(body),
  });
  const res = await handleMcpPost(req, env, scopes, callApi);
  return { status: res.status, json: (await res.json()) as Record<string, any> };
}

describe("MCP Streamable HTTP transport, Origin allowlist, scopes & destructive gates", () => {
  it("enforces Origin allowlist on /mcp and handles initialize + tools/list end-to-end", async () => {
    const env = makeEnv({ ALLOWED_ORIGINS: "https://trusted.app" });
    const { accessToken } = await authorizeAndMintToken(env, { write: true });

    // Disallowed Origin -> 403
    const blocked = await callWorker(env, "/mcp", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Origin: "https://evil.app",
        Authorization: `Bearer ${accessToken}`,
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "initialize",
        params: { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "t", version: "1" } },
      }),
    });
    assert.equal(blocked.status, 403);

    // Allowed Origin -> 200
    const allowed = await callWorker(env, "/mcp", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Origin: "https://trusted.app",
        Authorization: `Bearer ${accessToken}`,
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "initialize",
        params: { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "t", version: "1" } },
      }),
    });
    assert.equal(allowed.status, 200);
    const initJson = (await allowed.json()) as { result: { serverInfo: { name: string; version: string } } };
    assert.equal(initJson.result.serverInfo.name, "dnspod-mcp");
    assert.equal(initJson.result.serverInfo.version, "1.0.0");
  });

  it("filters tools by mcp:read / mcp:write, live READ_ONLY downgrade, and ALLOW_DESTRUCTIVE_DOMAIN_OPS", async () => {
    assert.equal(ALL_TOOLS.length, 19);

    // 1) Read-only token -> 9 read tools only
    const envDefault = makeEnv();
    const readList = await mcpRpc(envDefault, new Set(["mcp:read"]), {
      jsonrpc: "2.0",
      id: 1,
      method: "tools/list",
    });
    const readNames: string[] = readList.json.result.tools.map((t: { name: string }) => t.name);
    assert.equal(readNames.length, 9);
    assert.ok(!readNames.includes("create_record"));
    assert.ok(!readNames.includes("delete_domain"));

    // 2) Write token with default env (ALLOW_DESTRUCTIVE_DOMAIN_OPS unset) -> 18 tools (no delete_domain)
    const writeList = await mcpRpc(envDefault, new Set(["mcp:read", "mcp:write"]), {
      jsonrpc: "2.0",
      id: 2,
      method: "tools/list",
    });
    const writeNames: string[] = writeList.json.result.tools.map((t: { name: string }) => t.name);
    assert.equal(writeNames.length, 18);
    assert.ok(writeNames.includes("create_record"));
    assert.ok(!writeNames.includes("delete_domain"));

    // Calling delete_domain while gate is closed fails
    const blockedDelete = await mcpRpc(envDefault, new Set(["mcp:read", "mcp:write"]), {
      jsonrpc: "2.0",
      id: 3,
      method: "tools/call",
      params: { name: "delete_domain", arguments: { domain: "example.com", confirm_domain: "example.com" } },
    });
    assert.equal(blockedDelete.json.result.isError, true);

    // 3) Write token + ALLOW_DESTRUCTIVE_DOMAIN_OPS=true -> all 19 tools & compact tools/list payload
    const envDestructive = makeEnv({ ALLOW_DESTRUCTIVE_DOMAIN_OPS: "true" });
    const fullList = await mcpRpc(envDestructive, new Set(["mcp:read", "mcp:write"]), {
      jsonrpc: "2.0",
      id: 4,
      method: "tools/list",
    });
    assert.equal(fullList.json.result.tools.length, 19);
    assert.ok(fullList.json.result.tools.some((t: { name: string }) => t.name === "delete_domain"));
    // Compactness check: all 19 tools serialized under 21 KB (< 5.2K tokens, vs ~5.5K tokens for 9 tools in v3)
    assert.ok(JSON.stringify(fullList.json.result.tools).length < 21_000);

    // 4) Live READ_ONLY=true strips write tools even if token has mcp:write
    const envReadOnly = makeEnv({ READ_ONLY: "true", ALLOW_DESTRUCTIVE_DOMAIN_OPS: "true" });
    const roList = await mcpRpc(envReadOnly, new Set(["mcp:read", "mcp:write"]), {
      jsonrpc: "2.0",
      id: 5,
      method: "tools/list",
    });
    assert.equal(roList.json.result.tools.length, 9);
  });
});

describe("All 19 DNSPod tools: validation, safety confirmations, API mapping & structuredContent", () => {
  it("executes all 5 domain tools and enforces confirm_domain + lowercase ModifyDomainStatus", async () => {
    const env = makeEnv({ ALLOW_DESTRUCTIVE_DOMAIN_OPS: "true" });
    const scopes = new Set(["mcp:read", "mcp:write"]);
    const { calls, callApi } = makeMockApi((action, payload) => {
      if (action === "DescribeDomainList") {
        return {
          RequestId: "r-dom-list",
          DomainCountInfo: { DomainTotal: 1 },
          DomainList: [{ DomainId: 42, Name: "example.com", Status: "ENABLE", Grade: "DP_FREE", TTL: 600, RecordCount: 5 }],
        };
      }
      if (action === "DescribeDomain") {
        return {
          RequestId: "r-dom-get",
          DomainInfo: { DomainId: 42, Domain: "example.com", Status: "ENABLE", Grade: "DP_FREE", DnspodNsList: ["ns1.dnspod.net"] },
        };
      }
      if (action === "CreateDomain") {
        return { RequestId: "r-dom-create", DomainInfo: { Id: 99, Domain: payload.Domain, GradeNsList: ["ns1.dnspod.net"] } };
      }
      return { RequestId: "r-ok" };
    });

    const listRes = await mcpRpc(env, scopes, { jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "list_domains", arguments: { type: "MINE", limit: 10 } } }, callApi);
    assert.equal(listRes.json.result.structuredContent.total, 1);
    assert.equal(listRes.json.result.structuredContent.domains[0].name, "example.com");

    // get_domain with domain_id only (no domain string required!)
    const getRes = await mcpRpc(env, scopes, { jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "get_domain", arguments: { domain_id: 42 } } }, callApi);
    assert.equal(getRes.json.result.structuredContent.domain.name, "example.com");
    assert.equal(calls.at(-1)!.payload.DomainId, 42);

    // create_domain
    const createRes = await mcpRpc(env, scopes, { jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "create_domain", arguments: { domain: "new.example.com" } } }, callApi);
    assert.equal(createRes.json.result.structuredContent.id, 99);

    // set_domain_status normalizes uppercase "DISABLE" -> lowercase "disable"
    const statusRes = await mcpRpc(env, scopes, { jsonrpc: "2.0", id: 4, method: "tools/call", params: { name: "set_domain_status", arguments: { domain: "example.com", status: "DISABLE" } } }, callApi);
    assert.equal(statusRes.json.result.structuredContent.status, "disable");
    assert.equal(calls.at(-1)!.action, "ModifyDomainStatus");
    assert.equal(calls.at(-1)!.payload.Status, "disable");

    // delete_domain with wrong confirm_domain -> rejected WITHOUT calling DeleteDomain
    const badConfirm = await mcpRpc(env, scopes, { jsonrpc: "2.0", id: 5, method: "tools/call", params: { name: "delete_domain", arguments: { domain: "example.com", confirm_domain: "wrong.com" } } }, callApi);
    assert.equal(badConfirm.json.result.isError, true);
    assert.match(badConfirm.json.result.content[0].text, /CONFIRMATION_MISMATCH/);
    assert.ok(!calls.some((c) => c.action === "DeleteDomain"));

    // delete_domain with domain_id only -> resolves via DescribeDomain then matches confirm_domain
    const okDelete = await mcpRpc(env, scopes, { jsonrpc: "2.0", id: 6, method: "tools/call", params: { name: "delete_domain", arguments: { domain_id: 42, confirm_domain: "example.com" } } }, callApi);
    assert.equal(okDelete.json.result.structuredContent.deleted, true);
    assert.equal(calls.at(-1)!.action, "DeleteDomain");
  });

  it("executes all 6 record tools and enforces FQDN rejection, MX requirement, and uppercase ModifyRecordStatus", async () => {
    const env = makeEnv();
    const scopes = new Set(["mcp:read", "mcp:write"]);
    const { calls, callApi } = makeMockApi((action) => {
      if (action === "DescribeRecordList") {
        return {
          RequestId: "r-rec-list",
          RecordCountInfo: { TotalCount: 1, ListCount: 1 },
          RecordList: [{ RecordId: 101, Name: "www", Type: "A", Line: "默认", Value: "1.2.3.4", TTL: 600, Status: "ENABLE" }],
        };
      }
      if (action === "DescribeRecord") {
        return {
          RequestId: "r-rec-get",
          RecordInfo: { Id: 101, SubDomain: "www", RecordType: "A", RecordLine: "默认", Value: "1.2.3.4", TTL: 600, Enabled: 1 },
        };
      }
      if (action === "CreateRecord" || action === "ModifyRecord" || action === "ModifyRecordStatus") {
        return { RequestId: "r-rec-mut", RecordId: 101 };
      }
      return { RequestId: "r-rec-del" };
    });

    // Reject FQDN in subdomain
    const fqdnErr = await mcpRpc(env, scopes, {
      jsonrpc: "2.0",
      id: 1,
      method: "tools/call",
      params: { name: "create_record", arguments: { domain: "example.com", subdomain: "www.example.com", record_type: "A", value: "1.2.3.4" } },
    }, callApi);
    assert.equal(fqdnErr.json.result.isError, true);
    assert.match(fqdnErr.json.result.content[0].text, /FQDN/);

    // Reject MX without mx priority
    const mxErr = await mcpRpc(env, scopes, {
      jsonrpc: "2.0",
      id: 2,
      method: "tools/call",
      params: { name: "create_record", arguments: { domain: "example.com", subdomain: "@", record_type: "MX", value: "mail.example.com" } },
    }, callApi);
    assert.equal(mxErr.json.result.isError, true);
    assert.match(mxErr.json.result.content[0].text, /mx priority/i);
    assert.equal(calls.length, 0);

    // Reject missing both domain and domain_id
    const missingDom = await mcpRpc(env, scopes, {
      jsonrpc: "2.0",
      id: 3,
      method: "tools/call",
      params: { name: "list_records", arguments: {} },
    }, callApi);
    assert.equal(missingDom.json.result.isError, true);

    // Happy path for all 6 record tools
    const lr = await mcpRpc(env, scopes, { jsonrpc: "2.0", id: 4, method: "tools/call", params: { name: "list_records", arguments: { domain: "example.com", subdomain: "www" } } }, callApi);
    assert.equal(lr.json.result.structuredContent.records[0].id, 101);
    assert.equal(calls.at(-1)!.payload.Subdomain, "www"); // lowercase d

    const gr = await mcpRpc(env, scopes, { jsonrpc: "2.0", id: 5, method: "tools/call", params: { name: "get_record", arguments: { domain: "example.com", record_id: 101 } } }, callApi);
    assert.equal(gr.json.result.structuredContent.record.value, "1.2.3.4");

    const cr = await mcpRpc(env, scopes, { jsonrpc: "2.0", id: 6, method: "tools/call", params: { name: "create_record", arguments: { domain: "example.com", subdomain: "@", record_type: "mx", value: "mx1.example.com", mx: 10 } } }, callApi);
    assert.equal(cr.json.result.structuredContent.record_id, 101);
    assert.equal(calls.at(-1)!.payload.SubDomain, "@"); // capital D
    assert.equal(calls.at(-1)!.payload.MX, 10);

    const ur = await mcpRpc(env, scopes, { jsonrpc: "2.0", id: 7, method: "tools/call", params: { name: "update_record", arguments: { domain: "example.com", record_id: 101, subdomain: "www", record_type: "A", value: "5.6.7.8" } } }, callApi);
    assert.equal(ur.json.result.structuredContent.value, "5.6.7.8");

    // set_record_status normalizes lowercase "disable" -> uppercase "DISABLE"
    const sr = await mcpRpc(env, scopes, { jsonrpc: "2.0", id: 8, method: "tools/call", params: { name: "set_record_status", arguments: { domain: "example.com", record_id: 101, status: "disable" } } }, callApi);
    assert.equal(sr.json.result.structuredContent.status, "DISABLE");
    assert.equal(calls.at(-1)!.action, "ModifyRecordStatus");
    assert.equal(calls.at(-1)!.payload.Status, "DISABLE");

    const dr = await mcpRpc(env, scopes, { jsonrpc: "2.0", id: 9, method: "tools/call", params: { name: "delete_record", arguments: { domain: "example.com", record_id: 101 } } }, callApi);
    assert.equal(dr.json.result.structuredContent.deleted, true);
  });

  it("executes all 3 batch tools and enforces confirm_count & 2000-record cap", async () => {
    const env = makeEnv();
    const scopes = new Set(["mcp:read", "mcp:write"]);
    const { calls, callApi } = makeMockApi(() => ({ RequestId: "r-batch", JobId: 777, DetailList: [{ DomainId: 42, Status: "ok" }] }));

    // batch_create_records
    const bc = await mcpRpc(env, scopes, {
      jsonrpc: "2.0",
      id: 1,
      method: "tools/call",
      params: { name: "batch_create_records", arguments: { domain_ids: [42], records: [{ subdomain: "api", record_type: "A", value: "1.1.1.1" }] } },
    }, callApi);
    assert.equal(bc.json.result.structuredContent.job_id, 777);
    assert.deepEqual(calls.at(-1)!.payload.DomainIdList, ["42"]);

    // batch_modify_records -> MX requires mx
    const bmErr = await mcpRpc(env, scopes, {
      jsonrpc: "2.0",
      id: 2,
      method: "tools/call",
      params: { name: "batch_modify_records", arguments: { record_ids: [1, 2], change: "record_type", change_to: "MX" } },
    }, callApi);
    assert.equal(bmErr.json.result.isError, true);

    const bmOk = await mcpRpc(env, scopes, {
      jsonrpc: "2.0",
      id: 3,
      method: "tools/call",
      params: { name: "batch_modify_records", arguments: { record_ids: [1, 2], change: "ttl", change_to: "300" } },
    }, callApi);
    assert.equal(bmOk.json.result.structuredContent.job_id, 777);

    // batch_delete_records confirm_count mismatch -> rejected before upstream call
    const bdMismatch = await mcpRpc(env, scopes, {
      jsonrpc: "2.0",
      id: 4,
      method: "tools/call",
      params: { name: "batch_delete_records", arguments: { record_ids: [1, 2, 3], confirm_count: 2 } },
    }, callApi);
    assert.equal(bdMismatch.json.result.isError, true);
    assert.match(bdMismatch.json.result.content[0].text, /CONFIRMATION_MISMATCH/);

    // batch_delete_records > 2000 items -> rejected before upstream call
    const tooMany = Array.from({ length: 2001 }, (_, i) => i + 1);
    const bdOver = await mcpRpc(env, scopes, {
      jsonrpc: "2.0",
      id: 5,
      method: "tools/call",
      params: { name: "batch_delete_records", arguments: { record_ids: tooMany, confirm_count: 2001 } },
    }, callApi);
    assert.equal(bdOver.json.result.isError, true);
    assert.ok(!calls.some((c) => c.action === "DeleteRecordBatch"));

    // batch_delete_records valid
    const bdOk = await mcpRpc(env, scopes, {
      jsonrpc: "2.0",
      id: 6,
      method: "tools/call",
      params: { name: "batch_delete_records", arguments: { record_ids: [1, 2, 3], confirm_count: 3 } },
    }, callApi);
    assert.equal(bdOk.json.result.structuredContent.deleted_count, 3);
    assert.equal(calls.at(-1)!.action, "DeleteRecordBatch");
  });

  it("executes all 5 analytics & metadata tools, validates dates, auto-resolves grade, and maps upstream errors", async () => {
    const env = makeEnv();
    const scopes = new Set(["mcp:read"]);
    const { calls, callApi } = makeMockApi((action) => {
      if (action === "DescribeDomainAnalytics" || action === "DescribeSubdomainAnalytics") {
        return {
          RequestId: "r-ana",
          Info: { Domain: "example.com", DnsTotal: 150 },
          Data: [{ DateKey: "2025-05-01", Num: 150 }],
        };
      }
      if (action === "DescribeDomain") {
        return { RequestId: "r-dom", DomainInfo: { DomainId: 42, Domain: "example.com", Grade: "DP_PLUS" } };
      }
      if (action === "DescribeRecordLineList") {
        return { RequestId: "r-lines", LineList: [{ Name: "默认", LineId: "0" }], LineGroupList: [] };
      }
      if (action === "DescribeRecordType") {
        return { RequestId: "r-types", TypeList: ["A", "AAAA", "CNAME", "MX", "TXT"] };
      }
      if (action === "DescribeDomainGroupList") {
        return { RequestId: "r-groups", GroupList: [{ GroupId: 1, GroupName: "Prod", Size: 3 }] };
      }
      throw new DnspodApiError("AuthFailure.SignatureFailure", "Bad signature", { requestId: "req-auth-fail" });
    });

    // Reject impossible calendar date & inverted range
    const badDate = await mcpRpc(env, scopes, {
      jsonrpc: "2.0",
      id: 1,
      method: "tools/call",
      params: { name: "get_domain_analytics", arguments: { domain: "example.com", start_date: "2025-02-30", end_date: "2025-03-01" } },
    }, callApi);
    assert.equal(badDate.json.result.isError, true);

    const inverted = await mcpRpc(env, scopes, {
      jsonrpc: "2.0",
      id: 2,
      method: "tools/call",
      params: { name: "get_domain_analytics", arguments: { domain: "example.com", start_date: "2025-05-10", end_date: "2025-05-01" } },
    }, callApi);
    assert.equal(inverted.json.result.isError, true);

    // Valid analytics
    const da = await mcpRpc(env, scopes, {
      jsonrpc: "2.0",
      id: 3,
      method: "tools/call",
      params: { name: "get_domain_analytics", arguments: { domain: "example.com", start_date: "2025-05-01", end_date: "2025-05-01" } },
    }, callApi);
    assert.equal(da.json.result.structuredContent.total_queries, 150);

    const sa = await mcpRpc(env, scopes, {
      jsonrpc: "2.0",
      id: 4,
      method: "tools/call",
      params: { name: "get_subdomain_analytics", arguments: { domain: "example.com", subdomain: "www", start_date: "2025-05-01", end_date: "2025-05-01" } },
    }, callApi);
    assert.equal(sa.json.result.structuredContent.subdomain, "www");

    // list_record_lines without domain_grade auto-fetches Grade via DescribeDomain
    const lines = await mcpRpc(env, scopes, {
      jsonrpc: "2.0",
      id: 5,
      method: "tools/call",
      params: { name: "list_record_lines", arguments: { domain: "example.com" } },
    }, callApi);
    assert.equal(lines.json.result.structuredContent.domain_grade, "DP_PLUS");
    assert.equal(lines.json.result.structuredContent.lines[0].name, "默认");
    assert.equal(calls.at(-2)!.action, "DescribeDomain");
    assert.equal(calls.at(-1)!.action, "DescribeRecordLineList");

    // list_record_types & list_domain_groups
    const types = await mcpRpc(env, scopes, {
      jsonrpc: "2.0",
      id: 6,
      method: "tools/call",
      params: { name: "list_record_types", arguments: { domain_grade: "DP_FREE" } },
    }, callApi);
    assert.ok(types.json.result.structuredContent.types.includes("CNAME"));

    const groups = await mcpRpc(env, scopes, {
      jsonrpc: "2.0",
      id: 7,
      method: "tools/call",
      params: { name: "list_domain_groups", arguments: {} },
    }, callApi);
    assert.equal(groups.json.result.structuredContent.groups[0].name, "Prod");

    // Upstream DnspodApiError maps to isError=true with Code & RequestId
    const failingApi: DnspodInvoker = async () => {
      throw new DnspodApiError("LimitExceeded", "Rate limited", { requestId: "req-429" });
    };
    const errRes = await mcpRpc(env, scopes, {
      jsonrpc: "2.0",
      id: 8,
      method: "tools/call",
      params: { name: "list_domain_groups", arguments: {} },
    }, failingApi);
    assert.equal(errRes.json.result.isError, true);
    assert.match(errRes.json.result.content[0].text, /\[LimitExceeded\] Rate limited \(RequestId: req-429\)/);
  });
});
