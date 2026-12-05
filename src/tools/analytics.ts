// Analytics tools (2): get_domain_analytics, get_subdomain_analytics.
import { z } from "zod";
import type { DescribeDomainAnalyticsResponse, DescribeSubdomainAnalyticsResponse } from "../dnspod/types.js";
import {
  DATE_INPUT,
  DNS_FORMAT_INPUT,
  DOMAIN_TARGET_SHAPE,
  assertValidDateRange,
  assertValidSubdomain,
  defineTool,
  resolveDomainTarget,
  type RegisteredToolSpec,
} from "./schemas.js";

export const analyticsTools: readonly RegisteredToolSpec[] = [
  defineTool({
    name: "get_domain_analytics",
    title: "Get Domain DNS Analytics",
    description: "Query DNS request volume for a domain over a date range (YYYY-MM-DD, daily or hourly).",
    scope: "mcp:read",
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
    inputSchema: {
      ...DOMAIN_TARGET_SHAPE,
      start_date: DATE_INPUT.describe("Start date inclusive (YYYY-MM-DD)"),
      end_date: DATE_INPUT.describe("End date inclusive (YYYY-MM-DD)"),
      dns_format: DNS_FORMAT_INPUT.describe('Aggregation granularity: "DATE" (default) or "HOUR"'),
    },
    async execute(args, { env, callApi }) {
      const target = resolveDomainTarget(args);
      assertValidDateRange(args.start_date, args.end_date);
      const res = await callApi<DescribeDomainAnalyticsResponse>(env, "DescribeDomainAnalytics", {
        ...target,
        StartDate: args.start_date,
        EndDate: args.end_date,
        DnsFormat: args.dns_format,
      });
      const points = (res.Data ?? []).map((p) => ({
        date: p.DateKey,
        ...(p.HourKey !== undefined ? { hour: p.HourKey } : {}),
        queries: p.Num,
      }));
      const total = res.Info?.DnsTotal ?? points.reduce((sum, p) => sum + p.queries, 0);
      return {
        summary: `Domain ${res.Info?.Domain ?? (target.Domain || target.DomainId)} had ${total} queries (${args.start_date} to ${args.end_date}, ${points.length} bucket(s)).`,
        data: {
          domain: res.Info?.Domain ?? (target.Domain || undefined),
          start_date: args.start_date,
          end_date: args.end_date,
          dns_format: args.dns_format,
          total_queries: total,
          points,
          request_id: res.RequestId,
        },
      };
    },
  }),
  defineTool({
    name: "get_subdomain_analytics",
    title: "Get Subdomain DNS Analytics",
    description: "Query DNS request volume for a specific subdomain host label over a date range (YYYY-MM-DD).",
    scope: "mcp:read",
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
    inputSchema: {
      ...DOMAIN_TARGET_SHAPE,
      subdomain: z.string().trim().min(1).max(253).describe('Host label only (e.g. "www", "@"), never full FQDN'),
      start_date: DATE_INPUT.describe("Start date inclusive (YYYY-MM-DD)"),
      end_date: DATE_INPUT.describe("End date inclusive (YYYY-MM-DD)"),
      dns_format: DNS_FORMAT_INPUT.describe('Aggregation granularity: "DATE" (default) or "HOUR"'),
    },
    async execute(args, { env, callApi }) {
      const target = resolveDomainTarget(args);
      const subdomain = assertValidSubdomain(args.subdomain, target.Domain || undefined)!;
      assertValidDateRange(args.start_date, args.end_date);
      const res = await callApi<DescribeSubdomainAnalyticsResponse>(env, "DescribeSubdomainAnalytics", {
        ...target,
        Subdomain: subdomain, // Tencent DescribeSubdomainAnalytics uses lowercase "d"
        StartDate: args.start_date,
        EndDate: args.end_date,
        DnsFormat: args.dns_format,
      });
      const points = (res.Data ?? []).map((p) => ({
        date: p.DateKey,
        ...(p.HourKey !== undefined ? { hour: p.HourKey } : {}),
        queries: p.Num,
      }));
      const total = res.Info?.DnsTotal ?? points.reduce((sum, p) => sum + p.queries, 0);
      return {
        summary: `Subdomain ${subdomain} had ${total} queries (${args.start_date} to ${args.end_date}, ${points.length} bucket(s)).`,
        data: {
          domain: res.Info?.Domain ?? (target.Domain || undefined),
          subdomain,
          start_date: args.start_date,
          end_date: args.end_date,
          dns_format: args.dns_format,
          total_queries: total,
          points,
          request_id: res.RequestId,
        },
      };
    },
  }),
];
