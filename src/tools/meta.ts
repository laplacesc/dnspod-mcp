// Metadata discovery tools (3): list_record_lines, list_record_types, list_domain_groups.
import { z } from "zod";
import type {
  DescribeDomainGroupListResponse,
  DescribeDomainResponse,
  DescribeRecordLineListResponse,
  DescribeRecordTypeResponse,
} from "../dnspod/types.js";
import {
  DOMAIN_TARGET_SHAPE,
  ToolValidationError,
  defineTool,
  resolveDomainTarget,
  type RegisteredToolSpec,
} from "./schemas.js";

export const metaTools: readonly RegisteredToolSpec[] = [
  defineTool({
    name: "list_record_lines",
    title: "List Allowed Record Lines",
    description:
      "List valid resolution lines and line groups for a domain. Auto-resolves domain_grade via get_domain if omitted.",
    scope: "mcp:read",
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
    inputSchema: {
      ...DOMAIN_TARGET_SHAPE,
      domain_grade: z
        .string()
        .trim()
        .min(1)
        .max(32)
        .optional()
        .describe("DNSPod plan grade (e.g. DP_FREE, DP_PLUS, D_FREE). Auto-fetched if omitted."),
    },
    async execute(args, { env, callApi }) {
      const target = resolveDomainTarget(args);
      let grade = args.domain_grade;
      if (!grade) {
        const info = await callApi<DescribeDomainResponse>(env, "DescribeDomain", target);
        grade = info.DomainInfo?.Grade;
        if (!grade) {
          throw new ToolValidationError("Could not determine domain_grade; please pass domain_grade explicitly");
        }
      }
      const res = await callApi<DescribeRecordLineListResponse>(env, "DescribeRecordLineList", {
        ...target,
        DomainGrade: grade,
      });
      const lines = (res.LineList ?? []).map((l) => ({ name: l.Name, line_id: l.LineId }));
      const lineGroups = (res.LineGroupList ?? []).map((g) => ({
        name: g.Name,
        line_id: g.LineId,
        type: g.Type,
        lines: g.LineList ?? [],
      }));
      return {
        summary: `Found ${lines.length} line(s) and ${lineGroups.length} line group(s) for grade ${grade}.`,
        data: {
          domain_grade: grade,
          lines,
          line_groups: lineGroups,
          request_id: res.RequestId,
        },
      };
    },
  }),
  defineTool({
    name: "list_record_types",
    title: "List Allowed Record Types",
    description: "List DNS record types supported by a DNSPod plan grade (e.g. DP_FREE, DP_PLUS, DP_EXPERT).",
    scope: "mcp:read",
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
    inputSchema: {
      domain_grade: z.string().trim().min(1).max(32).describe("DNSPod plan grade, e.g. DP_FREE, DP_PLUS, D_FREE"),
    },
    async execute(args, { env, callApi }) {
      const res = await callApi<DescribeRecordTypeResponse>(env, "DescribeRecordType", {
        DomainGrade: args.domain_grade,
      });
      const types = res.TypeList ?? [];
      return {
        summary: `Grade ${args.domain_grade} supports ${types.length} record type(s): ${types.join(", ")}.`,
        data: {
          domain_grade: args.domain_grade,
          types,
          request_id: res.RequestId,
        },
      };
    },
  }),
  defineTool({
    name: "list_domain_groups",
    title: "List Domain Groups",
    description: "List all domain groups in the DNSPod account.",
    scope: "mcp:read",
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
    inputSchema: {},
    async execute(_args, { env, callApi }) {
      const res = await callApi<DescribeDomainGroupListResponse>(env, "DescribeDomainGroupList", {});
      const groups = (res.GroupList ?? []).map((g) => ({
        id: g.GroupId,
        name: g.GroupName,
        size: g.Size ?? 0,
        type: g.GroupType,
      }));
      return {
        summary: `Listed ${groups.length} domain group(s).`,
        data: {
          groups,
          request_id: res.RequestId,
        },
      };
    },
  }),
];
