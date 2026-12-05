// Single DNS record tools (6): list_records, get_record, create_record, update_record, set_record_status, delete_record.
import { z } from "zod";
import type {
  DescribeRecordListResponse,
  DescribeRecordResponse,
  RecordMutationResponse,
  TencentResponseBase,
} from "../dnspod/types.js";
import {
  DOMAIN_TARGET_SHAPE,
  STATUS_INPUT,
  assertMxIfNeeded,
  assertValidSubdomain,
  defineTool,
  omitUndefined,
  resolveDomainTarget,
  type RegisteredToolSpec,
} from "./schemas.js";

const SORT_FIELDS = ["name", "line", "type", "value", "weight", "mx", "ttl", "updated_on"] as const;

export const recordTools: readonly RegisteredToolSpec[] = [
  defineTool({
    name: "list_records",
    title: "List DNS Records",
    description: "List DNS records under a domain with optional subdomain, type, line, keyword, sort, and pagination.",
    scope: "mcp:read",
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
    inputSchema: {
      ...DOMAIN_TARGET_SHAPE,
      subdomain: z.string().trim().max(253).optional().describe('Host label only (e.g. "@", "www"), never full FQDN'),
      record_type: z.string().trim().min(1).max(20).optional().describe("Record type filter, e.g. A, AAAA, CNAME, MX, TXT"),
      record_line: z.string().trim().max(50).optional().describe('Line name filter, e.g. "默认"'),
      record_line_id: z.string().trim().max(50).optional().describe("Line ID filter (overrides record_line)"),
      group_id: z.number().int().min(0).optional().describe("Record group ID"),
      keyword: z.string().trim().max(100).optional().describe("Search keyword on host or value"),
      sort_field: z.enum(SORT_FIELDS).optional().describe("Sort column"),
      sort_type: z.enum(["ASC", "DESC"]).optional().describe("Sort direction"),
      offset: z.number().int().min(0).optional().describe("Pagination offset"),
      limit: z.number().int().min(1).max(3000).optional().describe("Max records to return (1-3000)"),
    },
    async execute(args, { env, callApi }) {
      const target = resolveDomainTarget(args);
      const subdomain = assertValidSubdomain(args.subdomain, target.Domain || undefined);
      const payload = omitUndefined({
        ...target,
        Subdomain: subdomain, // Tencent DescribeRecordList uses lowercase "d"
        RecordType: args.record_type?.toUpperCase(),
        RecordLine: args.record_line,
        RecordLineId: args.record_line_id,
        GroupId: args.group_id,
        Keyword: args.keyword,
        SortField: args.sort_field,
        SortType: args.sort_type,
        Offset: args.offset,
        Limit: args.limit,
      });
      const res = await callApi<DescribeRecordListResponse>(env, "DescribeRecordList", payload);
      const records = (res.RecordList ?? []).map((r) => ({
        id: r.RecordId,
        subdomain: r.Name,
        type: r.Type,
        line: r.Line,
        line_id: r.LineId,
        value: r.Value,
        ttl: r.TTL,
        mx: r.MX,
        weight: r.Weight ?? undefined,
        status: r.Status,
        remark: r.Remark ?? "",
        updated_on: r.UpdatedOn ?? "",
      }));
      const total = res.RecordCountInfo?.TotalCount ?? records.length;
      return {
        summary: `Listed ${records.length} of ${total} record(s) for ${target.Domain || target.DomainId}.`,
        data: {
          total,
          list_count: res.RecordCountInfo?.ListCount ?? records.length,
          records,
          request_id: res.RequestId,
        },
      };
    },
  }),
  defineTool({
    name: "get_record",
    title: "Get DNS Record Details",
    description: "Get full details of a single DNS record by record_id.",
    scope: "mcp:read",
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
    inputSchema: {
      ...DOMAIN_TARGET_SHAPE,
      record_id: z.number().int().positive().describe("Numeric RecordId"),
    },
    async execute(args, { env, callApi }) {
      const target = resolveDomainTarget(args);
      const res = await callApi<DescribeRecordResponse>(env, "DescribeRecord", {
        ...target,
        RecordId: args.record_id,
      });
      const info = res.RecordInfo;
      return {
        summary: info
          ? `Record ${info.Id}: ${info.SubDomain} ${info.RecordType} -> ${info.Value} (TTL ${info.TTL}).`
          : `Retrieved record ${args.record_id}.`,
        data: {
          record: info
            ? {
                id: info.Id,
                subdomain: info.SubDomain,
                type: info.RecordType,
                line: info.RecordLine,
                line_id: info.RecordLineId,
                value: info.Value,
                ttl: info.TTL,
                mx: info.MX,
                weight: info.Weight ?? undefined,
                enabled: info.Enabled,
                remark: info.Remark ?? "",
                updated_on: info.UpdatedOn ?? "",
              }
            : null,
          request_id: res.RequestId,
        },
      };
    },
  }),
  defineTool({
    name: "create_record",
    title: "Create DNS Record",
    description: 'Create a DNS record under a domain. Use relative host labels ("@", "www") and supply mx for MX records.',
    scope: "mcp:write",
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: true },
    inputSchema: {
      ...DOMAIN_TARGET_SHAPE,
      subdomain: z.string().trim().min(1).max(253).default("@").describe('Host label (default "@"), never full FQDN'),
      record_type: z.string().trim().min(1).max(20).describe("Record type, e.g. A, AAAA, CNAME, MX, TXT, SRV, CAA"),
      value: z.string().trim().min(1).max(4096).describe("Record value"),
      record_line: z.string().trim().min(1).max(50).default("默认").describe('Resolution line (default "默认")'),
      record_line_id: z.string().trim().max(50).optional().describe("Resolution line ID (overrides record_line)"),
      mx: z.number().int().min(1).max(20).optional().describe("MX priority 1-20 (required when record_type is MX)"),
      ttl: z.number().int().min(1).max(604800).optional().describe("TTL in seconds (1-604800)"),
      weight: z.number().int().min(0).max(100).optional().describe("Load-balancing weight (0-100)"),
      status: STATUS_INPUT.optional().describe('Initial status: "enable" or "disable"'),
      remark: z.string().max(500).optional().describe("Optional remark"),
    },
    async execute(args, { env, callApi }) {
      const target = resolveDomainTarget(args);
      const subdomain = assertValidSubdomain(args.subdomain, target.Domain || undefined) ?? "@";
      const recordType = args.record_type.toUpperCase();
      assertMxIfNeeded(recordType, args.mx);

      const payload = omitUndefined({
        ...target,
        SubDomain: subdomain, // Tencent CreateRecord uses capital "D"
        RecordType: recordType,
        RecordLine: args.record_line,
        RecordLineId: args.record_line_id,
        Value: args.value,
        MX: args.mx,
        TTL: args.ttl,
        Weight: args.weight,
        Status: args.status ? args.status.toUpperCase() : undefined,
        Remark: args.remark,
      });
      const res = await callApi<RecordMutationResponse>(env, "CreateRecord", payload);
      return {
        summary: `Created ${recordType} record ${subdomain} -> ${args.value} (record_id=${res.RecordId ?? "unknown"}).`,
        data: {
          record_id: res.RecordId,
          subdomain,
          record_type: recordType,
          value: args.value,
          request_id: res.RequestId,
        },
      };
    },
  }),
  defineTool({
    name: "update_record",
    title: "Update DNS Record",
    description: "Modify an existing DNS record by record_id. Supply mx when record_type is MX.",
    scope: "mcp:write",
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: true },
    inputSchema: {
      ...DOMAIN_TARGET_SHAPE,
      record_id: z.number().int().positive().describe("Numeric RecordId to update"),
      subdomain: z.string().trim().min(1).max(253).default("@").describe('Host label (default "@"), never full FQDN'),
      record_type: z.string().trim().min(1).max(20).describe("Record type"),
      value: z.string().trim().min(1).max(4096).describe("New record value"),
      record_line: z.string().trim().min(1).max(50).default("默认").describe('Resolution line (default "默认")'),
      record_line_id: z.string().trim().max(50).optional().describe("Resolution line ID (overrides record_line)"),
      mx: z.number().int().min(1).max(20).optional().describe("MX priority 1-20 (required when record_type is MX)"),
      ttl: z.number().int().min(1).max(604800).optional().describe("TTL in seconds (1-604800)"),
      weight: z.number().int().min(0).max(100).optional().describe("Load-balancing weight (0-100)"),
      status: STATUS_INPUT.optional().describe('Record status: "enable" or "disable"'),
      remark: z.string().max(500).optional().describe("Optional remark"),
    },
    async execute(args, { env, callApi }) {
      const target = resolveDomainTarget(args);
      const subdomain = assertValidSubdomain(args.subdomain, target.Domain || undefined) ?? "@";
      const recordType = args.record_type.toUpperCase();
      assertMxIfNeeded(recordType, args.mx);

      const payload = omitUndefined({
        ...target,
        RecordId: args.record_id,
        SubDomain: subdomain,
        RecordType: recordType,
        RecordLine: args.record_line,
        RecordLineId: args.record_line_id,
        Value: args.value,
        MX: args.mx,
        TTL: args.ttl,
        Weight: args.weight,
        Status: args.status ? args.status.toUpperCase() : undefined,
        Remark: args.remark,
      });
      const res = await callApi<RecordMutationResponse>(env, "ModifyRecord", payload);
      return {
        summary: `Updated record ${res.RecordId ?? args.record_id}: ${subdomain} ${recordType} -> ${args.value}.`,
        data: {
          record_id: res.RecordId ?? args.record_id,
          subdomain,
          record_type: recordType,
          value: args.value,
          request_id: res.RequestId,
        },
      };
    },
  }),
  defineTool({
    name: "set_record_status",
    title: "Enable or Disable DNS Record",
    description: "Enable or pause a single DNS record (normalizes status to uppercase ENABLE/DISABLE).",
    scope: "mcp:write",
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: true },
    inputSchema: {
      ...DOMAIN_TARGET_SHAPE,
      record_id: z.number().int().positive().describe("Numeric RecordId"),
      status: STATUS_INPUT.describe('Target status: "enable" or "disable"'),
    },
    async execute(args, { env, callApi }) {
      const target = resolveDomainTarget(args);
      const normalized = args.status.toUpperCase() as "ENABLE" | "DISABLE";
      const res = await callApi<RecordMutationResponse>(env, "ModifyRecordStatus", {
        ...target,
        RecordId: args.record_id,
        Status: normalized,
      });
      return {
        summary: `Set record ${res.RecordId ?? args.record_id} status to ${normalized}.`,
        data: {
          record_id: res.RecordId ?? args.record_id,
          status: normalized,
          request_id: res.RequestId,
        },
      };
    },
  }),
  defineTool({
    name: "delete_record",
    title: "Delete DNS Record",
    description: "Permanently delete a single DNS record by record_id.",
    scope: "mcp:write",
    annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: false, openWorldHint: true },
    inputSchema: {
      ...DOMAIN_TARGET_SHAPE,
      record_id: z.number().int().positive().describe("Numeric RecordId to delete"),
    },
    async execute(args, { env, callApi }) {
      const target = resolveDomainTarget(args);
      const res = await callApi<TencentResponseBase>(env, "DeleteRecord", {
        ...target,
        RecordId: args.record_id,
      });
      return {
        summary: `Deleted record ${args.record_id}.`,
        data: {
          deleted: true,
          record_id: args.record_id,
          request_id: res.RequestId,
        },
      };
    },
  }),
];
