// Domain lifecycle tools (5): list_domains, get_domain, create_domain, set_domain_status, delete_domain.
import { z } from "zod";
import type {
  CreateDomainResponse,
  DescribeDomainListResponse,
  DescribeDomainResponse,
  TencentResponseBase,
} from "../dnspod/types.js";
import {
  DOMAIN_TARGET_SHAPE,
  STATUS_INPUT,
  ToolValidationError,
  defineTool,
  omitUndefined,
  resolveDomainTarget,
  type RegisteredToolSpec,
} from "./schemas.js";

const DOMAIN_LIST_TYPES = [
  "ALL",
  "MINE",
  "SHARE",
  "ISMARK",
  "PAUSE",
  "VIP",
  "RECENT",
  "SHARE_OUT",
  "FREE",
] as const;

export const domainTools: readonly RegisteredToolSpec[] = [
  defineTool({
    name: "list_domains",
    title: "List DNSPod Domains",
    description: "List domains in the DNSPod account with optional filter, keyword search, and pagination.",
    scope: "mcp:read",
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
    inputSchema: {
      type: z.enum(DOMAIN_LIST_TYPES).optional().describe("Domain category filter (default ALL)"),
      offset: z.number().int().min(0).optional().describe("Pagination offset"),
      limit: z.number().int().min(1).max(3000).optional().describe("Max domains to return (1-3000)"),
      group_id: z.number().int().min(0).optional().describe("Filter by domain group ID"),
      keyword: z.string().trim().max(100).optional().describe("Filter by domain keyword"),
    },
    async execute(args, { env, callApi }) {
      const payload = omitUndefined({
        Type: args.type,
        Offset: args.offset,
        Limit: args.limit,
        GroupId: args.group_id,
        Keyword: args.keyword,
      });
      const res = await callApi<DescribeDomainListResponse>(env, "DescribeDomainList", payload);
      const domains = (res.DomainList ?? []).map((d) => ({
        id: d.DomainId,
        name: d.Name,
        status: d.Status,
        grade: d.Grade,
        ttl: d.TTL,
        record_count: d.RecordCount ?? 0,
        group_id: d.GroupId ?? 0,
        dns_status: d.DNSStatus ?? "",
        remark: d.Remark ?? "",
        updated_on: d.UpdatedOn ?? "",
      }));
      const total = res.DomainCountInfo?.DomainTotal ?? domains.length;
      return {
        summary: `Listed ${domains.length} of ${total} domain(s).`,
        data: {
          total,
          counts: res.DomainCountInfo ?? {},
          domains,
          request_id: res.RequestId,
        },
      };
    },
  }),
  defineTool({
    name: "get_domain",
    title: "Get Domain Details",
    description: "Get detailed status, grade, NS servers, and metadata for one domain by domain or domain_id.",
    scope: "mcp:read",
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
    inputSchema: {
      ...DOMAIN_TARGET_SHAPE,
    },
    async execute(args, { env, callApi }) {
      const target = resolveDomainTarget(args);
      const res = await callApi<DescribeDomainResponse>(env, "DescribeDomain", target);
      const info = res.DomainInfo;
      return {
        summary: info
          ? `Domain ${info.Domain} (id=${info.DomainId}, status=${info.Status}, grade=${info.Grade}).`
          : "Domain info retrieved.",
        data: {
          domain: info
            ? {
                id: info.DomainId,
                name: info.Domain,
                status: info.Status,
                grade: info.Grade,
                grade_title: info.GradeTitle,
                group_id: info.GroupId,
                ttl: info.TTL,
                dns_status: info.DNSStatus,
                record_count: info.RecordCount,
                remark: info.Remark,
                dnspod_ns: info.DnspodNsList ?? [],
                actual_ns: info.ActualNsList ?? [],
                created_on: info.CreatedOn,
                updated_on: info.UpdatedOn,
              }
            : null,
          request_id: res.RequestId,
        },
      };
    },
  }),
  defineTool({
    name: "create_domain",
    title: "Create Domain",
    description: "Add a new domain to DNSPod authoritative DNS hosting.",
    scope: "mcp:write",
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: true },
    inputSchema: {
      domain: z.string().trim().min(1).max(253).describe("Apex domain to add, e.g. example.com"),
      group_id: z.number().int().min(1).optional().describe("Optional domain group ID"),
      is_mark: z.enum(["yes", "no"]).optional().describe("Whether to star the domain"),
    },
    async execute(args, { env, callApi }) {
      const domain = args.domain.toLowerCase().replace(/\.$/, "");
      const payload = omitUndefined({
        Domain: domain,
        GroupId: args.group_id,
        IsMark: args.is_mark,
      });
      const res = await callApi<CreateDomainResponse>(env, "CreateDomain", payload);
      return {
        summary: `Created domain ${res.DomainInfo?.Domain ?? domain} (id=${res.DomainInfo?.Id ?? "unknown"}).`,
        data: {
          id: res.DomainInfo?.Id,
          domain: res.DomainInfo?.Domain ?? domain,
          punycode: res.DomainInfo?.Punycode,
          ns_list: res.DomainInfo?.GradeNsList ?? [],
          request_id: res.RequestId,
        },
      };
    },
  }),
  defineTool({
    name: "set_domain_status",
    title: "Enable or Disable Domain",
    description: "Enable or disable DNS resolution for a domain (normalizes status to lowercase enable/disable).",
    scope: "mcp:write",
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: true },
    inputSchema: {
      ...DOMAIN_TARGET_SHAPE,
      status: STATUS_INPUT.describe('Target status: "enable" or "disable"'),
    },
    async execute(args, { env, callApi }) {
      const target = resolveDomainTarget(args);
      const normalized = args.status.toLowerCase() as "enable" | "disable";
      const res = await callApi<TencentResponseBase>(env, "ModifyDomainStatus", {
        ...target,
        Status: normalized,
      });
      return {
        summary: `Set domain ${target.Domain || target.DomainId} status to ${normalized}.`,
        data: {
          domain: target.Domain || undefined,
          domain_id: target.DomainId,
          status: normalized,
          request_id: res.RequestId,
        },
      };
    },
  }),
  defineTool({
    name: "delete_domain",
    title: "Delete Domain",
    description:
      "Permanently delete a domain and its records from DNSPod. Requires ALLOW_DESTRUCTIVE_DOMAIN_OPS=true and confirm_domain matching the exact domain name.",
    scope: "mcp:write",
    destructiveDomainOp: true,
    annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: false, openWorldHint: true },
    inputSchema: {
      ...DOMAIN_TARGET_SHAPE,
      confirm_domain: z.string().trim().min(1).describe("Must exactly match the target domain name to confirm deletion"),
    },
    async execute(args, { env, callApi }) {
      const target = resolveDomainTarget(args);
      let expectedDomain = target.Domain;
      if (!expectedDomain) {
        const info = await callApi<DescribeDomainResponse>(env, "DescribeDomain", target);
        expectedDomain = info.DomainInfo?.Domain?.toLowerCase() ?? "";
        if (!expectedDomain) {
          throw new ToolValidationError("Unable to resolve target domain name for confirmation", "CONFIRMATION_FAILED");
        }
      }

      const confirm = args.confirm_domain.trim().toLowerCase().replace(/\.$/, "");
      if (confirm !== expectedDomain) {
        throw new ToolValidationError(
          `confirm_domain ("${args.confirm_domain}") must exactly match target domain "${expectedDomain}"`,
          "CONFIRMATION_MISMATCH"
        );
      }

      const res = await callApi<TencentResponseBase>(env, "DeleteDomain", target);
      return {
        summary: `Deleted domain ${expectedDomain}.`,
        data: {
          deleted: true,
          domain: expectedDomain,
          domain_id: target.DomainId,
          request_id: res.RequestId,
        },
      };
    },
  }),
];
