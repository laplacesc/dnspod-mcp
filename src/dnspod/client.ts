// Tencent Cloud DNSPod 2021-03-23 OpenAPI client (TC3-HMAC-SHA256).
import type { Env } from "../config.js";
import { hmac, importHmacKey, sha256Hex, toHex } from "../crypto.js";
import type { TencentEnvelope, TencentResponseBase } from "./types.js";

const SERVICE = "dnspod";
const HOST = "dnspod.tencentcloudapi.com";
const VERSION = "2021-03-23";
const DEFAULT_TIMEOUT_MS = 15_000;

export class DnspodApiError extends Error {
  readonly code: string;
  readonly requestId?: string;
  readonly status?: number;

  constructor(code: string, message: string, options: { requestId?: string; status?: number } = {}) {
    super(message);
    this.name = "DnspodApiError";
    this.code = code;
    this.requestId = options.requestId;
    this.status = options.status;
  }
}

export interface DnspodRequestOptions {
  fetchFn?: typeof fetch;
  timeoutMs?: number;
  nowMs?: number;
}

// Derived signing key depends on both UTC date and credential identity (never reused across secret rotations).
let cachedSigning: { cacheKey: string; key: CryptoKey } | null = null;

async function getSigningKey(secretId: string, secretKey: string, date: string): Promise<CryptoKey> {
  const credentialHash = await sha256Hex(`${secretId}\0${secretKey}`);
  const cacheKey = `${date}\0${credentialHash}`;
  if (!cachedSigning || cachedSigning.cacheKey !== cacheKey) {
    const kDate = await hmac("TC3" + secretKey, date);
    const kService = await hmac(kDate, SERVICE);
    const kSigning = await hmac(kService, "tc3_request");
    cachedSigning = { cacheKey, key: await importHmacKey(kSigning) };
  }
  return cachedSigning.key;
}

/** Resets isolate signing key cache (intended for unit tests). */
export function resetSigningKeyCache(): void {
  cachedSigning = null;
}

export async function dnspodRequest<T extends TencentResponseBase>(
  env: Env,
  action: string,
  payload: Record<string, unknown> = {},
  options: DnspodRequestOptions = {}
): Promise<T> {
  const secretId = env.TENCENTCLOUD_SECRET_ID?.trim();
  const secretKey = env.TENCENTCLOUD_SECRET_KEY?.trim();
  if (!secretId || !secretKey) {
    throw new DnspodApiError("Misconfigured", "Missing TENCENTCLOUD_SECRET_ID or TENCENTCLOUD_SECRET_KEY");
  }

  const ts = Math.floor((options.nowMs ?? Date.now()) / 1000);
  const date = new Date(ts * 1000).toISOString().slice(0, 10);
  const body = JSON.stringify(payload);
  const signedHeaders = "content-type;host;x-tc-action";
  const canonicalRequest = [
    "POST",
    "/",
    "",
    `content-type:application/json; charset=utf-8\nhost:${HOST}\nx-tc-action:${action.toLowerCase()}\n`,
    signedHeaders,
    await sha256Hex(body),
  ].join("\n");

  const scope = `${date}/${SERVICE}/tc3_request`;
  const stringToSign = ["TC3-HMAC-SHA256", String(ts), scope, await sha256Hex(canonicalRequest)].join("\n");
  const signingKey = await getSigningKey(secretId, secretKey, date);
  const signature = toHex(await hmac(signingKey, stringToSign));

  const headers: Record<string, string> = {
    "Content-Type": "application/json; charset=utf-8",
    "X-TC-Action": action,
    "X-TC-Timestamp": String(ts),
    "X-TC-Version": VERSION,
    Authorization: `TC3-HMAC-SHA256 Credential=${secretId}/${scope}, SignedHeaders=${signedHeaders}, Signature=${signature}`,
  };
  if (env.TENCENTCLOUD_REGION) headers["X-TC-Region"] = env.TENCENTCLOUD_REGION;

  const fetchImpl = options.fetchFn ?? fetch;
  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;

  let res: Response;
  try {
    res = await fetchImpl(`https://${HOST}/`, {
      method: "POST",
      headers,
      body,
      signal: AbortSignal.timeout(timeoutMs),
    });
  } catch (err) {
    const isTimeout =
      err instanceof Error && (err.name === "TimeoutError" || err.name === "AbortError");
    throw new DnspodApiError(
      isTimeout ? "UpstreamTimeout" : "UpstreamNetworkError",
      isTimeout
        ? `DNSPod API request (${action}) timed out after ${timeoutMs}ms`
        : `DNSPod API request (${action}) failed to connect`
    );
  }

  let data: TencentEnvelope<T>;
  try {
    data = (await res.json()) as TencentEnvelope<T>;
  } catch {
    throw new DnspodApiError(
      "UpstreamInvalidResponse",
      `DNSPod API returned HTTP ${res.status} with a non-JSON body`,
      { status: res.status }
    );
  }

  const response = data?.Response;
  if (response?.Error) {
    throw new DnspodApiError(response.Error.Code, response.Error.Message, {
      requestId: response.RequestId,
      status: res.status,
    });
  }
  if (!res.ok) {
    throw new DnspodApiError(
      "UpstreamHttpError",
      `DNSPod API returned HTTP ${res.status}`,
      { requestId: response?.RequestId, status: res.status }
    );
  }
  if (!response) {
    throw new DnspodApiError(
      "UpstreamInvalidResponse",
      `DNSPod API returned HTTP ${res.status} without a Response object`,
      { status: res.status }
    );
  }
  return response;
}
