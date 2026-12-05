// Encoding, hashing, HMAC and HS256 JWT helpers on WebCrypto.

const enc = new TextEncoder();
const dec = new TextDecoder();

export interface JwtPayload {
  iss: string;
  aud: string;
  sub: string;
  client_id: string;
  scope: string;
  iat: number;
  exp: number;
  jti: string;
  [key: string]: unknown;
}

export function b64url(bytes: Uint8Array | ArrayBuffer): string {
  const u8 = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let bin = "";
  for (let i = 0; i < u8.length; i++) bin += String.fromCharCode(u8[i]!);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function b64urlDecode(str: string): Uint8Array {
  if (!/^[A-Za-z0-9_-]*$/.test(str)) throw new Error("invalid base64url");
  const bin = atob(str.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((str.length + 3) % 4));
  return Uint8Array.from(bin, (c) => c.charCodeAt(0));
}

export function toHex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

export function randomToken(bytes = 32): string {
  return b64url(crypto.getRandomValues(new Uint8Array(bytes)));
}

async function sha256(str: string): Promise<Uint8Array> {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", enc.encode(str)));
}

export async function sha256Hex(str: string): Promise<string> {
  return toHex(await sha256(str));
}

export async function sha256b64url(str: string): Promise<string> {
  return b64url(await sha256(str));
}

export function importHmacKey(raw: string | Uint8Array): Promise<CryptoKey> {
  const keyData = typeof raw === "string" ? enc.encode(raw) : raw;
  return crypto.subtle.importKey(
    "raw",
    keyData,
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign", "verify"]
  );
}

/** HMAC-SHA256; `key` is a CryptoKey or raw key material (string / bytes). */
export async function hmac(key: CryptoKey | string | Uint8Array, message: string): Promise<Uint8Array> {
  const k = key instanceof CryptoKey ? key : await importHmacKey(key);
  return new Uint8Array(await crypto.subtle.sign("HMAC", k, enc.encode(message)));
}

/** Constant-time string equality (compares fixed-length SHA-256 digests). */
export async function safeEqual(a: string, b: string): Promise<boolean> {
  const [x, y] = await Promise.all([sha256(String(a)), sha256(String(b))]);
  let diff = 0;
  for (let i = 0; i < x.length; i++) diff |= x[i]! ^ y[i]!;
  return diff === 0;
}

let jwtKeyCache: { secretHash: string; key: CryptoKey } | null = null;
async function jwtKeyFor(secret: string): Promise<CryptoKey> {
  const secretHash = await sha256Hex("jwt:" + secret);
  if (!jwtKeyCache || jwtKeyCache.secretHash !== secretHash) {
    jwtKeyCache = { secretHash, key: await importHmacKey(secret) };
  }
  return jwtKeyCache.key;
}

const JWT_HEADER = b64url(enc.encode(JSON.stringify({ alg: "HS256", typ: "JWT" })));

export async function signJwt(payload: JwtPayload, secret: string): Promise<string> {
  const body = JWT_HEADER + "." + b64url(enc.encode(JSON.stringify(payload)));
  return body + "." + b64url(await hmac(await jwtKeyFor(secret), body));
}

/** Verifies an HS256 JWT; requires `exp` in the future and exact `iss` / `aud`. Returns the payload or null. */
export async function verifyJwt(
  token: string,
  secret: string,
  expected: { iss: string; aud: string }
): Promise<JwtPayload | null> {
  const parts = token.split(".");
  if (parts.length !== 3) return null;
  const [headerPart, payloadPart, sigPart] = parts as [string, string, string];
  try {
    const header = JSON.parse(dec.decode(b64urlDecode(headerPart))) as { alg?: unknown };
    if (header.alg !== "HS256") return null;
    const ok = await crypto.subtle.verify(
      "HMAC",
      await jwtKeyFor(secret),
      b64urlDecode(sigPart),
      enc.encode(headerPart + "." + payloadPart)
    );
    if (!ok) return null;
    const payload = JSON.parse(dec.decode(b64urlDecode(payloadPart))) as Partial<JwtPayload>;
    if (typeof payload.exp !== "number" || payload.exp <= Math.floor(Date.now() / 1000)) return null;
    if (payload.iss !== expected.iss || payload.aud !== expected.aud) return null;
    if (typeof payload.scope !== "string" || typeof payload.client_id !== "string") return null;
    return payload as JwtPayload;
  } catch {
    return null;
  }
}
