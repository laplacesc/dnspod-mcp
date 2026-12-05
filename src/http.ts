// Response helpers, shared security headers, and byte-bounded body readers.

export const CORS: Record<string, string> = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Authorization, Accept, MCP-Protocol-Version",
  "Access-Control-Expose-Headers": "WWW-Authenticate",
  "Access-Control-Max-Age": "86400",
};

export const NO_STORE: Record<string, string> = {
  "Cache-Control": "no-store",
  Pragma: "no-cache",
};

export const PUBLIC_CACHE: Record<string, string> = {
  "Cache-Control": "public, max-age=300",
};

const HTML_SECURITY: Record<string, string> = {
  "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'",
  "X-Frame-Options": "DENY",
  "X-Content-Type-Options": "nosniff",
  // Same-origin referrer ensures browsers send `Origin` on same-origin form POSTs.
  "Referrer-Policy": "same-origin",
};

export class PayloadTooLargeError extends RangeError {
  constructor(maxBytes: number) {
    super(`Request body exceeds ${maxBytes} bytes`);
    this.name = "PayloadTooLargeError";
  }
}

export function json(data: unknown, status = 200, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "Content-Type": "application/json", "X-Content-Type-Options": "nosniff", ...headers },
  });
}

export function html(body: string, status = 200, headers: Record<string, string> = {}): Response {
  return new Response(body, {
    status,
    headers: { "Content-Type": "text/html; charset=utf-8", ...HTML_SECURITY, ...headers },
  });
}

export function methodNotAllowed(allow: string): Response {
  return json({ error: "Method not allowed" }, 405, { ...CORS, Allow: allow });
}

/**
 * Reads a request body as UTF-8 while strictly enforcing `maxBytes` on actual byte length.
 * Throws `PayloadTooLargeError` as soon as declared or streamed bytes exceed `maxBytes`.
 */
export async function readBoundedText(request: Request, maxBytes: number): Promise<string> {
  const declaredLength = Number(request.headers.get("Content-Length") || 0);
  if (Number.isFinite(declaredLength) && declaredLength > maxBytes) {
    throw new PayloadTooLargeError(maxBytes);
  }

  if (!request.body) return "";

  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;

  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value) continue;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel().catch(() => {});
        throw new PayloadTooLargeError(maxBytes);
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }

  const merged = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return new TextDecoder("utf-8", { fatal: true, ignoreBOM: false }).decode(merged);
}

/** Parses a JSON body bounded by real UTF-8 byte length. */
export async function readJson(request: Request, maxBytes: number): Promise<unknown> {
  const text = await readBoundedText(request, maxBytes);
  return JSON.parse(text);
}

/** Parses an application/x-www-form-urlencoded body bounded by real UTF-8 byte length. */
export async function readForm(request: Request, maxBytes: number): Promise<Record<string, string>> {
  const text = await readBoundedText(request, maxBytes);
  return Object.fromEntries(new URLSearchParams(text));
}

function fnv1aHex(input: string): string {
  let hash = 0x811c9dc5;
  for (let i = 0; i < input.length; i++) {
    hash ^= input.charCodeAt(i);
    hash = Math.imul(hash, 0x01000193);
  }
  return (hash >>> 0).toString(16).padStart(8, "0");
}

/** Rate-limit key for the caller: IPv4 address, IPv6 /64 prefix, or a header fingerprint when IP is absent. */
export function clientNetwork(request: Request): string {
  const raw = request.headers.get("CF-Connecting-IP")?.trim().toLowerCase();
  if (!raw) {
    const ua = request.headers.get("User-Agent") ?? "";
    const lang = request.headers.get("Accept-Language") ?? "";
    const host = request.headers.get("Host") ?? "";
    return `anon:${fnv1aHex(`${ua}\0${lang}\0${host}`)}`;
  }
  if (!raw.includes(":")) return raw;
  if (raw.includes(".")) return raw.slice(raw.lastIndexOf(":") + 1); // IPv4-mapped, e.g. ::ffff:192.0.2.1
  const [head = "", tail = ""] = raw.split("::");
  const left = head ? head.split(":") : [];
  const right = tail ? tail.split(":") : [];
  const groups = [...left, ...Array<string>(Math.max(0, 8 - left.length - right.length)).fill("0"), ...right];
  return groups.slice(0, 4).map((g) => g.replace(/^0+(?=.)/, "")).join(":") + "::/64";
}

const HTML_ESCAPES: Record<string, string> = {
  "&": "&amp;",
  "<": "&lt;",
  ">": "&gt;",
  '"': "&quot;",
  "'": "&#39;",
};

export function escapeHtml(value: unknown): string {
  return String(value).replace(/[&<>"']/g, (c) => HTML_ESCAPES[c] ?? c);
}
