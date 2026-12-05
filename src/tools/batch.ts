// Batch DNS record tools (3): batch_create_records, batch_modify_records, batch_delete_records.
import { z } from "zod";
import type { BatchRecordDetail, BatchRecordResponse } from "../dnspod/types.js";
import {
  ToolValidationError,
  assertMxIfNeeded,
  assertValidSubdomain,
  defineTool,
  omitUndefined,
  type RegisteredToolSpec,
} from "./schemas.js";

const BATCH_CHANGE_FIELDS = ["sub_domain", "record_type", "area", "value", "mx", "ttl", "status"] as const;

const batchCreateItemSchema = z.object({
  subdomain: z.string().trim().min(1).max(253).default("@").describe('Host label (default "@")'),
  record_type: z.string().trim().min(1).max(20).describe("Record type"),
  value: z.string().trim().min(1).max(4096).describe("Record value"),
  record_line: z.string().trim().min(1).max(50).default("默认").describe('Resolution line (default "默认")'),
  record_line_id: z.string().trim().max(50).optional().describe("Resolution line ID"),
  mx: z.number().int().min(1).max(20).optional().describe("MX priority 1-20 (required for MX)"),
  ttl: z.number().int().min(1).max(604800).optional().describe("TTL in seconds"),
  weight: z.number().int().min(0).max(100).optional().describe("Weight 0-100"),
  enabled: z.number().int().min(0).max(1).optional().describe("1=enabled, 0=disabled"),
  remark: z.string().max(500).optional().describe("Optional remark"),
});

function normalizeBatchDetails(details: BatchRecordDetail[] | undefined) {
  return (details ?? []).map((d) => ({
    detail_id: d.DetailId,
    domain: d.Domain,
    domain_id: d.DomainId,
    status: d.Status,
    operation: d.Operation,
    err_msg: d.ErrMsg || undefined,
    records: (d.RecordList ?? []).map((r) => ({
      record_id: r.RecordId,
      subdomain: r.SubDomain,
      type: r.RecordType,
      line: r.RecordLine,
      value: r.Value,
      ttl: r.TTL,
      mx: r.MX,
      status: r.Status,
      operation: r.Operation,
      err_msg: r.ErrMsg || undefined,
    })),
  }));
}

export const batchTools: readonly RegisteredToolSpec[] = [
  defineTool({
    name: "batch_create_records",
    title: "Batch Create DNS Records",
    description: "Create multiple DNS records across one or more domains by domain_ids; returns async job_id and details.",
    scope: "mcp:write",
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: true },
    inputSchema: {
      domain_ids: z
        .array(z.union([z.number().int().positive(), z.string().trim().regex(/^\d+$/)]))
        .min(1)
        .max(500)
        .describe("Target DNSPod DomainId list"),
      records: z.array(batchCreateItemSchema).min(1).max(1000).describe("Records to create"),
    },
    async execute(args, { env, callApi }) {
      const recordList = args.records.map((item) => {
        const subdomain = assertValidSubdomain(item.subdomain, undefined) ?? "@";
        const recordType = item.record_type.toUpperCase();
        assertMxIfNeeded(recordType, item.mx);
        return omitUndefined({
          SubDomain: subdomain,
          RecordType: recordType,
          Value: item.value,
          RecordLine: item.record_line,
          RecordLineId: item.record_line_id,
          MX: item.mx,
          TTL: item.ttl,
          Weight: item.weight,
          Enabled: item.enabled,
          Remark: item.remark,
        });
      });

      const res = await callApi<BatchRecordResponse>(env, "CreateRecordBatch", {
        DomainIdList: args.domain_ids.map((id) => String(id)),
        RecordList: recordList,
      });
      const details = normalizeBatchDetails(res.DetailList);
      return {
        summary: `Submitted batch create job ${res.JobId ?? "unknown"} (${recordList.length} record template(s) across ${args.domain_ids.length} domain(s)).`,
        data: {
          job_id: res.JobId,
          details,
          request_id: res.RequestId,
        },
      };
    },
  }),
  defineTool({
    name: "batch_modify_records",
    title: "Batch Modify DNS Records",
    description: "Batch modify a single attribute across multiple record_ids; requires mx when changing record_type to MX.",
    scope: "mcp:write",
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: true },
    inputSchema: {
      record_ids: z.array(z.number().int().positive()).min(1).max(2000).describe("Target RecordId list"),
      change: z.enum(BATCH_CHANGE_FIELDS).describe("Field to modify"),
      change_to: z.string().trim().min(1).max(4096).describe("New value for the selected field"),
      value: z.string().trim().min(1).max(4096).optional().describe("Optional new record value when changing record_type"),
      mx: z
        .union([z.number().int().min(1).max(20), z.string().trim().regex(/^(?:[1-9]|1\d|20)$/)])
        .optional()
        .describe("MX priority 1-20 (required when change is record_type and change_to is MX)"),
    },
    async execute(args, { env, callApi }) {
      const changeTo =
        args.change === "record_type"
          ? args.change_to.toUpperCase()
          : args.change === "status"
            ? args.change_to.toLowerCase()
            : args.change_to;

      if (args.change === "record_type" && changeTo === "MX" && args.mx === undefined) {
        throw new ToolValidationError('mx priority (1-20) is required when changing record_type to "MX"');
      }
      if (args.change === "sub_domain") {
        assertValidSubdomain(changeTo, undefined);
      }

      const payload = omitUndefined({
        RecordIdList: args.record_ids,
        Change: args.change,
        ChangeTo: changeTo,
        Value: args.value,
        MX: args.mx !== undefined ? String(args.mx) : undefined,
      });
      const res = await callApi<BatchRecordResponse>(env, "ModifyRecordBatch", payload);
      const details = normalizeBatchDetails(res.DetailList);
      return {
        summary: `Submitted batch modify job ${res.JobId ?? "unknown"} (${args.record_ids.length} record(s), ${args.change}=${changeTo}).`,
        data: {
          job_id: res.JobId,
          details,
          request_id: res.RequestId,
        },
      };
    },
  }),
  defineTool({
    name: "batch_delete_records",
    title: "Batch Delete DNS Records",
    description:
      "Permanently delete up to 2000 DNS records by record_ids. Requires confirm_count to equal record_ids.length.",
    scope: "mcp:write",
    annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: false, openWorldHint: true },
    inputSchema: {
      record_ids: z.array(z.number().int().positive()).min(1).describe("Target RecordId list (1-2000 items)"),
      confirm_count: z.number().int().positive().describe("Must exactly equal record_ids.length to confirm bulk deletion"),
    },
    async execute(args, { env, callApi }) {
      if (args.record_ids.length > 2000) {
        throw new ToolValidationError("batch_delete_records accepts at most 2000 record_ids per call");
      }
      if (args.confirm_count !== args.record_ids.length) {
        throw new ToolValidationError(
          `confirm_count (${args.confirm_count}) must equal record_ids.length (${args.record_ids.length})`,
          "CONFIRMATION_MISMATCH"
        );
      }
      const res = await callApi<BatchRecordResponse>(env, "DeleteRecordBatch", {
        RecordIdList: args.record_ids,
      });
      const details = normalizeBatchDetails(res.DetailList);
      return {
        summary: `Submitted batch delete job ${res.JobId ?? "unknown"} for ${args.record_ids.length} record(s).`,
        data: {
          job_id: res.JobId,
          deleted_count: args.record_ids.length,
          details,
          request_id: res.RequestId,
        },
      };
    },
  }),
];
