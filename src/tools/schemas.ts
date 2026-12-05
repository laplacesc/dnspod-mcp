// Shared Zod schemas, parameter sanitizers, and cross-field validation helpers for DNSPod tools.
import { z } from "zod";
import type { Env } from "../config.js";
import type { DnspodRequestOptions } from "../dnspod/client.js";
import type { TencentResponseBase } from "../dnspod/types.js";

export type ToolScope = "mcp:read" | "mcp:write";

export type DnspodInvoker = <T extends TencentResponseBase>(
  env: Env,
  action: string,
  payload?: Record<string, unknown>,
  options?: DnspodRequestOptions
) => Promise<T>;
export interface ToolOutput {
  summary: string;
  data: Record<string, unknown>;
}

export interface ToolAnnotations {
  readOnlyHint: boolean;
  destructiveHint: boolean;
  idempotentHint: boolean;
  openWorldHint: boolean;
}

export interface ToolExecutionContext {
  env: Env;
  callApi: DnspodInvoker;
}

export interface ToolSpec<S extends z.ZodRawShape = z.ZodRawShape> {
  name: string;
  title: string;
  description: string;
  scope: ToolScope;
  destructiveDomainOp?: boolean;
  annotations: ToolAnnotations;
  inputSchema: S;
  execute: (args: z.infer<z.ZodObject<S>>, ctx: ToolExecutionContext) => Promise<ToolOutput>;
}

export interface RegisteredToolSpec {
  readonly name: string;
  readonly title: string;
  readonly description: string;
  readonly scope: ToolScope;
  readonly destructiveDomainOp?: boolean;
  readonly annotations: ToolAnnotations;
  readonly inputSchema: z.ZodRawShape;
  readonly execute: (args: Record<string, unknown>, ctx: ToolExecutionContext) => Promise<ToolOutput>;
}

/** Preserves strict per-tool Zod argument inference while exposing a uniform erased contract to the registry. */
export function defineTool<S extends z.ZodRawShape>(spec: ToolSpec<S>): RegisteredToolSpec {
  return {
    name: spec.name,
    title: spec.title,
    description: spec.description,
    scope: spec.scope,
    destructiveDomainOp: spec.destructiveDomainOp,
    annotations: spec.annotations,
    inputSchema: spec.inputSchema,
    execute(args, ctx) {
      return spec.execute(args as z.infer<z.ZodObject<S>>, ctx);
    },
  };
}

export class ToolValidationError extends Error {
  readonly code: string;

  constructor(message: string, code = "VALIDATION_ERROR") {
    super(message);
    this.name = "ToolValidationError";
    this.code = code;
  }
}

export const DOMAIN_TARGET_SHAPE = {
  domain: z.string().trim().min(1).max(253).optional().describe("Apex domain name, e.g. example.com"),
  domain_id: z.number().int().positive().optional().describe("Numeric DNSPod DomainId (takes priority if both provided)"),
};

export const STATUS_INPUT = z
  .string()
  .trim()
  .refine((v) => v.toLowerCase() === "enable" || v.toLowerCase() === "disable", {
    message: 'status must be "enable" or "disable"',
  });

export const DATE_INPUT = z
  .string()
  .trim()
  .regex(/^\d{4}-\d{2}-\d{2}$/, "Date must use YYYY-MM-DD format");

export const DNS_FORMAT_INPUT = z.enum(["DATE", "HOUR"]).default("DATE");

export function resolveDomainTarget(input: { domain?: string; domain_id?: number }): {
  Domain: string;
  DomainId?: number;
} {
  const domain = input.domain?.trim().toLowerCase().replace(/\.$/, "");
  const domainId = input.domain_id;
  if (!domain && domainId === undefined) {
    throw new ToolValidationError("Either domain or domain_id must be provided");
  }
  if (domainId !== undefined) {
    // Tencent Cloud prioritizes DomainId and ignores Domain when DomainId is supplied.
    return { Domain: domain ?? "", DomainId: domainId };
  }
  return { Domain: domain! };
}

/** Rejects accidental full FQDNs passed in `subdomain` (e.g. `www.example.com` for `example.com`). */
export function assertValidSubdomain(subdomain: string | undefined, domain: string | undefined): string | undefined {
  if (subdomain === undefined) return undefined;
  const sub = subdomain.trim();
  if (!sub) return undefined;
  const normalizedSub = sub.toLowerCase().replace(/\.$/, "");

  if (domain) {
    const normalizedDomain = domain.trim().toLowerCase().replace(/\.$/, "");
    if (normalizedSub === normalizedDomain || normalizedSub.endsWith("." + normalizedDomain)) {
      const suggested =
        normalizedSub === normalizedDomain
          ? "@"
          : normalizedSub.slice(0, -(normalizedDomain.length + 1));
      throw new ToolValidationError(
        `subdomain "${sub}" appears to be a full FQDN; pass only the host label (e.g. "${suggested}") instead`
      );
    }
  }
  if (sub.endsWith(".")) {
    throw new ToolValidationError(`subdomain "${sub}" must be a relative host label (e.g. "www" or "@"), not a trailing-dot FQDN`);
  }
  return sub;
}

/** Validates real calendar dates (rejecting e.g. 2025-02-30) and ensures start_date <= end_date. */
export function assertValidDateRange(startDate: string, endDate: string): void {
  const parseCalendar = (raw: string, label: string): number => {
    const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(raw);
    if (!m) throw new ToolValidationError(`${label} "${raw}" must use YYYY-MM-DD format`);
    const year = Number(m[1]);
    const month = Number(m[2]);
    const day = Number(m[3]);
    const dt = new Date(Date.UTC(year, month - 1, day));
    if (dt.getUTCFullYear() !== year || dt.getUTCMonth() !== month - 1 || dt.getUTCDate() !== day) {
      throw new ToolValidationError(`${label} "${raw}" is not a valid calendar date`);
    }
    return dt.getTime();
  };

  const startMs = parseCalendar(startDate, "start_date");
  const endMs = parseCalendar(endDate, "end_date");
  if (startMs > endMs) {
    throw new ToolValidationError(`start_date (${startDate}) must be on or before end_date (${endDate})`);
  }
}

export function assertMxIfNeeded(recordType: string, mx: number | undefined): void {
  if (recordType.trim().toUpperCase() === "MX" && mx === undefined) {
    throw new ToolValidationError('mx priority (1-20) is required when record_type is "MX"');
  }
}

export function omitUndefined(record: Record<string, unknown>): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(record)) {
    if (v !== undefined) out[k] = v;
  }
  return out;
}
