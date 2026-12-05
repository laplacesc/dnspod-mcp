import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { configError, destructiveDomainOpsAllowed, writeAllowed } from "../src/config.js";
import { b64url, safeEqual, sha256Hex, sha256b64url, signJwt, verifyJwt } from "../src/crypto.js";
import { DnspodApiError, dnspodRequest, resetSigningKeyCache } from "../src/dnspod/client.js";
import { PayloadTooLargeError, clientNetwork, readBoundedText, readForm, readJson } from "../src/http.js";
import { makeEnv } from "./support/env.js";

describe("crypto", () => {
  it("signs and verifies HS256 JWTs and rejects tampering, wrong iss/aud, and expiry", async () => {
    const secret = "s".repeat(32);
    const now = Math.floor(Date.now() / 1000);
    const tok = await signJwt(
      {
        iss: "https://a.test",
        aud: "https://a.test/mcp",
        sub: "owner",
        client_id: "cid",
        scope: "mcp:read",
        iat: now,
        exp: now + 60,
        jti: "j1",
      },
      secret
    );

    const ok = await verifyJwt(tok, secret, { iss: "https://a.test", aud: "https://a.test/mcp" });
    assert.equal(ok?.scope, "mcp:read");
    assert.equal(await verifyJwt(tok, "wrong-secret".padEnd(32, "x"), { iss: "https://a.test", aud: "https://a.test/mcp" }), null);
    assert.equal(await verifyJwt(tok, secret, { iss: "https://other.test", aud: "https://a.test/mcp" }), null);
    assert.equal(await verifyJwt(tok, secret, { iss: "https://a.test", aud: "https://a.test/other" }), null);

    // Tamper payload
    const [h, , s] = tok.split(".");
    const forged = `${h}.${b64url(JSON.stringify({ iss: "https://a.test", aud: "https://a.test/mcp", scope: "mcp:read mcp:write", exp: now + 60 }))}.${s}`;
    assert.equal(await verifyJwt(forged, secret, { iss: "https://a.test", aud: "https://a.test/mcp" }), null);

    // Expired token
    const expired = await signJwt(
      {
        iss: "https://a.test",
        aud: "https://a.test/mcp",
        sub: "owner",
        client_id: "cid",
        scope: "mcp:read",
        iat: now - 120,
        exp: now - 10,
        jti: "j2",
      },
      secret
    );
    assert.equal(await verifyJwt(expired, secret, { iss: "https://a.test", aud: "https://a.test/mcp" }), null);
  });

  it("computes standard SHA-256 hex and base64url digests and constant-time equality", async () => {
    assert.equal(await sha256Hex("abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    assert.equal(await sha256b64url("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"), "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM");
    assert.equal(await safeEqual("same", "same"), true);
    assert.equal(await safeEqual("same", "diff"), false);
  });
});

describe("http byte-bounded readers and network bucketing", () => {
  it("enforces exact UTF-8 byte limits on multi-byte payloads (not UTF-16 char length)", async () => {
    // 10 CJK characters = 30 UTF-8 bytes, only 10 JS characters.
    const cjk = "中文测试数据内容一二";
    assert.equal(cjk.length, 10);
    assert.equal(new TextEncoder().encode(cjk).byteLength, 30);

    const okReq = new Request("https://a.test/", { method: "POST", body: cjk });
    assert.equal(await readBoundedText(okReq, 30), cjk);

    const tooLargeReq = new Request("https://a.test/", { method: "POST", body: cjk });
    await assert.rejects(() => readBoundedText(tooLargeReq, 29), PayloadTooLargeError);

    const jsonReq = new Request("https://a.test/", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ name: "中".repeat(20) }), // > 60 bytes
    });
    await assert.rejects(() => readJson(jsonReq, 40), PayloadTooLargeError);

    const formReq = new Request("https://a.test/", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: "a=" + "x".repeat(50),
    });
    await assert.rejects(() => readForm(formReq, 40), PayloadTooLargeError);
  });

  it("buckets IPv6 to /64 and isolates missing client IP headers per fingerprint", () => {
    assert.equal(clientNetwork(new Request("https://a.test/", { headers: { "CF-Connecting-IP": "198.51.100.7" } })), "198.51.100.7");
    assert.equal(
      clientNetwork(new Request("https://a.test/", { headers: { "CF-Connecting-IP": "2001:db8:abcd:12::99" } })),
      "2001:db8:abcd:12::/64"
    );
    const anonA = clientNetwork(new Request("https://a.test/", { headers: { "User-Agent": "AgentA/1.0" } }));
    const anonB = clientNetwork(new Request("https://a.test/", { headers: { "User-Agent": "AgentB/2.0" } }));
    assert.notEqual(anonA, "unknown");
    assert.notEqual(anonA, anonB);
  });
});

describe("config validation", () => {
  it("validates all required secrets and rejects CHANGE_ME placeholders", () => {
    const valid = makeEnv();
    assert.equal(configError(valid), null);
    assert.equal(writeAllowed(valid), true);
    assert.equal(destructiveDomainOpsAllowed(valid), false);

    assert.match(configError(makeEnv({ TENCENTCLOUD_SECRET_ID: "" })) ?? "", /TENCENTCLOUD_SECRET_ID/);
    assert.match(configError(makeEnv({ TENCENTCLOUD_SECRET_KEY: "CHANGE_ME_SECRET" })) ?? "", /TENCENTCLOUD_SECRET_KEY/);
    assert.match(configError(makeEnv({ OAUTH_PASSWORD: "CHANGE_ME" })) ?? "", /OAUTH_PASSWORD/);
    assert.match(configError(makeEnv({ OAUTH_JWT_SECRET: "short" })) ?? "", /OAUTH_JWT_SECRET/);
    assert.match(configError(makeEnv({ OAUTH_JWT_SECRET: "CHANGE_ME_".repeat(5) })) ?? "", /OAUTH_JWT_SECRET/);

    assert.equal(writeAllowed(makeEnv({ READ_ONLY: "true" })), false);
    assert.equal(destructiveDomainOpsAllowed(makeEnv({ ALLOW_DESTRUCTIVE_DOMAIN_OPS: "true" })), true);
    assert.equal(destructiveDomainOpsAllowed(makeEnv({ ALLOW_DESTRUCTIVE_DOMAIN_OPS: "yes" })), false);
  });
});

describe("dnspod TC3-HMAC-SHA256 client", () => {
  it("computes deterministic TC3-HMAC-SHA256 signature and isolates cache on credential rotation", async () => {
    resetSigningKeyCache();
    const fixedNowMs = Date.UTC(2025, 0, 15, 12, 0, 0); // 1736942400 -> 2025-01-15
    const capturedHeaders: Headers[] = [];

    const mockFetch: typeof fetch = async (_input, init) => {
      capturedHeaders.push(new Headers(init?.headers));
      return new Response(JSON.stringify({ Response: { RequestId: "req-1", TypeList: ["A"] } }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    };

    const env1 = makeEnv({ TENCENTCLOUD_SECRET_ID: "AKID_ONE", TENCENTCLOUD_SECRET_KEY: "KEY_ONE", TENCENTCLOUD_REGION: "ap-guangzhou" });
    const res1 = await dnspodRequest(env1, "DescribeRecordType", { DomainGrade: "DP_FREE" }, { fetchFn: mockFetch, nowMs: fixedNowMs });
    assert.equal(res1.RequestId, "req-1");

    // Re-run with rotated secretKey on the exact same UTC date -> signature MUST change.
    const env2 = makeEnv({ TENCENTCLOUD_SECRET_ID: "AKID_ONE", TENCENTCLOUD_SECRET_KEY: "KEY_TWO" });
    await dnspodRequest(env2, "DescribeRecordType", { DomainGrade: "DP_FREE" }, { fetchFn: mockFetch, nowMs: fixedNowMs });

    const auth1 = capturedHeaders[0]!.get("Authorization")!;
    const auth2 = capturedHeaders[1]!.get("Authorization")!;
    assert.match(auth1, /^TC3-HMAC-SHA256 Credential=AKID_ONE\/2025-01-15\/dnspod\/tc3_request, SignedHeaders=content-type;host;x-tc-action, Signature=[0-9a-f]{64}$/);
    assert.equal(capturedHeaders[0]!.get("X-TC-Version"), "2021-03-23");
    assert.equal(capturedHeaders[0]!.get("X-TC-Timestamp"), "1736942400");
    assert.equal(capturedHeaders[0]!.get("X-TC-Region"), "ap-guangzhou");
    assert.notEqual(auth1, auth2);
  });

  it("maps Tencent Response.Error, non-JSON HTTP errors, and timeouts to DnspodApiError without leaking secrets", async () => {
    const env = makeEnv({ TENCENTCLOUD_SECRET_KEY: "SUPER_SECRET_KEY_VALUE" });

    // Tencent structured error
    await assert.rejects(
      () =>
        dnspodRequest(env, "DescribeDomain", { Domain: "missing.test" }, {
          fetchFn: async () =>
            new Response(
              JSON.stringify({
                Response: {
                  Error: { Code: "ResourceNotFound.NoDataOfDomain", Message: "Domain does not exist" },
                  RequestId: "req-err-1",
                },
              }),
              { status: 200 }
            ),
        }),
      (err: unknown) => {
        assert.ok(err instanceof DnspodApiError);
        assert.equal(err.code, "ResourceNotFound.NoDataOfDomain");
        assert.equal(err.requestId, "req-err-1");
        assert.doesNotMatch(err.message, /SUPER_SECRET_KEY_VALUE/);
        return true;
      }
    );

    // Non-JSON HTTP 502
    await assert.rejects(
      () =>
        dnspodRequest(env, "DescribeDomainList", {}, {
          fetchFn: async () => new Response("<html>Bad Gateway</html>", { status: 502 }),
        }),
      (err: unknown) => {
        assert.ok(err instanceof DnspodApiError);
        assert.equal(err.code, "UpstreamInvalidResponse");
        assert.equal(err.status, 502);
        return true;
      }
    );

    // Timeout
    await assert.rejects(
      () =>
        dnspodRequest(env, "DescribeDomainList", {}, {
          timeoutMs: 25,
          fetchFn: async (_u, init) => {
            const { promise, reject } = Promise.withResolvers<Response>();
            init?.signal?.addEventListener("abort", () =>
              reject(init.signal?.reason ?? new DOMException("Aborted", "TimeoutError"))
            );
            return promise;
          },
        }),
      (err: unknown) => {
        assert.ok(err instanceof DnspodApiError);
        assert.equal(err.code, "UpstreamTimeout");
        assert.doesNotMatch(err.message, /SUPER_SECRET_KEY_VALUE/);
        return true;
      }
    );
  });
});
