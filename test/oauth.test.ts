import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { sha256b64url } from "../src/crypto.js";
import { register } from "../src/oauth/server.js";
import { ISSUER, authorizeAndMintToken, callWorker, extractCsrfToken, makeEnv, makeEnvWithStore } from "./support/env.js";

describe("OAuth 2.1 discovery & health", () => {
  it("exposes RFC 8414 / RFC 9728 metadata and path-scoped WWW-Authenticate on 401", async () => {
    const env = makeEnv();
    const asMeta = (await (await callWorker(env, "/.well-known/oauth-authorization-server")).json()) as Record<string, unknown>;
    assert.equal(asMeta.issuer, ISSUER);
    assert.equal(asMeta.token_endpoint, ISSUER + "/token");
    assert.deepEqual(asMeta.code_challenge_methods_supported, ["S256"]);

    const prMeta = (await (await callWorker(env, "/.well-known/oauth-protected-resource/mcp")).json()) as Record<string, unknown>;
    assert.equal(prMeta.resource, ISSUER + "/mcp");

    const unauth = await callWorker(env, "/mcp", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize" }),
    });
    assert.equal(unauth.status, 401);
    assert.match(
      unauth.headers.get("WWW-Authenticate") ?? "",
      new RegExp(`resource_metadata="${ISSUER}/.well-known/oauth-protected-resource/mcp"`)
    );
  });

  it("reports incomplete configuration on /health and fails closed with 503 on operational routes", async () => {
    const env = makeEnv({ TENCENTCLOUD_SECRET_KEY: "CHANGE_ME" });
    const health = (await (await callWorker(env, "/health")).json()) as { ok: boolean; version: string; tools: number };
    assert.equal(health.ok, false);
    assert.equal(health.version, "1.0.0");
    assert.equal(health.tools, 19);

    const reg = await callWorker(env, "/register", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ redirect_uris: ["http://127.0.0.1:9999/cb"] }),
    });
    assert.equal(reg.status, 503);
  });
});

describe("OAuth 2.1 DCR & payload limits", () => {
  it("rejects oversized request bodies with HTTP 413", async () => {
    const env = makeEnv();
    const res = await callWorker(env, "/register", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ redirect_uris: ["https://client.test/cb"], pad: "x".repeat(20_000) }),
    });
    assert.equal(res.status, 413);
  });

  it("enforces registered client storage cap with HTTP 429", async () => {
    const env = makeEnv();
    const makeReg = (i: number) =>
      new Request(ISSUER + "/register", {
        method: "POST",
        headers: { "Content-Type": "application/json", "CF-Connecting-IP": `198.51.100.${i + 1}` },
        body: JSON.stringify({ redirect_uris: ["https://client.test/cb"], client_name: `C${i}` }),
      });

    assert.equal((await register(makeReg(1), env, 2)).status, 201);
    assert.equal((await register(makeReg(2), env, 2)).status, 201);
    const over = await register(makeReg(3), env, 2);
    assert.equal(over.status, 429);
    const body = (await over.json()) as { error: string };
    assert.equal(body.error, "temporarily_unavailable");
  });
});

describe("OAuth 2.1 /authorize CSRF nonce & consent security", () => {
  it("requires valid single-use CSRF nonce bound to the authorization request and blocks cross-origin POST", async () => {
    const env = makeEnv();
    const regRes = await callWorker(env, "/register", {
      method: "POST",
      headers: { "Content-Type": "application/json", "CF-Connecting-IP": "198.51.100.20" },
      body: JSON.stringify({ redirect_uris: ["http://127.0.0.1:4321/cb"] }),
    });
    const { client_id } = (await regRes.json()) as { client_id: string };
    const challenge = await sha256b64url("a".repeat(48));
    const qs = new URLSearchParams({
      response_type: "code",
      client_id,
      redirect_uri: "http://127.0.0.1:4321/cb",
      code_challenge: challenge,
      code_challenge_method: "S256",
      state: "s1",
    });

    const getRes = await callWorker(env, `/authorize?${qs.toString()}`);
    assert.equal(getRes.status, 200);
    const nonce = extractCsrfToken(await getRes.text());

    // 1) Cross-origin POST -> 403
    const crossOrigin = await callWorker(env, `/authorize?${qs.toString()}`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded", Origin: "https://evil.test" },
      body: new URLSearchParams({ csrf_token: nonce, password: env.OAUTH_PASSWORD! }).toString(),
    });
    assert.equal(crossOrigin.status, 403);

    // 2) Missing CSRF token (no Origin header) -> 403
    const noCsrf = await callWorker(env, `/authorize?${qs.toString()}`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ password: env.OAUTH_PASSWORD! }).toString(),
    });
    assert.equal(noCsrf.status, 403);

    // 3) Valid POST with nonce -> 302 code
    const ok = await callWorker(env, `/authorize?${qs.toString()}`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded", Origin: ISSUER },
      body: new URLSearchParams({ csrf_token: nonce, password: env.OAUTH_PASSWORD!, write: "1" }).toString(),
    });
    assert.equal(ok.status, 302);

    // 4) Replaying same nonce -> 403
    const replay = await callWorker(env, `/authorize?${qs.toString()}`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded", Origin: ISSUER },
      body: new URLSearchParams({ csrf_token: nonce, password: env.OAUTH_PASSWORD! }).toString(),
    });
    assert.equal(replay.status, 403);
  });
});

describe("OAuth 2.1 /token RFC 8707 resource, rotation, cross-client protection, revocation, and alarm cleanup", () => {
  it("rejects mismatched RFC 8707 resource parameter on /token with invalid_target", async () => {
    const env = makeEnv();
    const { clientId, refreshToken } = await authorizeAndMintToken(env, { write: true });

    const badResource = await callWorker(env, "/token", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "refresh_token",
        client_id: clientId,
        refresh_token: refreshToken,
        resource: "https://other-server.test/mcp",
      }).toString(),
    });
    assert.equal(badResource.status, 400);
    assert.equal(((await badResource.json()) as { error: string }).error, "invalid_target");

    // Legitimate refresh still works after rejected resource request
    const goodRefresh = await callWorker(env, "/token", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "refresh_token",
        client_id: clientId,
        refresh_token: refreshToken,
        resource: ISSUER + "/mcp",
      }).toString(),
    });
    assert.equal(goodRefresh.status, 200);
  });

  it("does NOT delete or invalidate client A's refresh token when client B attempts to consume it", async () => {
    const env = makeEnv();
    const clientA = await authorizeAndMintToken(env, { write: true, ip: "203.0.113.1" });
    const clientB = await authorizeAndMintToken(env, { write: false, ip: "203.0.113.2" });

    // Client B tries to redeem Client A's refresh token
    const theftAttempt = await callWorker(env, "/token", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "refresh_token",
        client_id: clientB.clientId,
        refresh_token: clientA.refreshToken,
      }).toString(),
    });
    assert.equal(theftAttempt.status, 400);
    assert.equal(((await theftAttempt.json()) as { error: string }).error, "invalid_grant");

    // Client A's refresh token MUST remain intact and redeemable
    const legitimate = await callWorker(env, "/token", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "refresh_token",
        client_id: clientA.clientId,
        refresh_token: clientA.refreshToken,
      }).toString(),
    });
    assert.equal(legitimate.status, 200);
  });

  it("revokes the entire family when an already-rotated refresh token is passed to /revoke OR replayed at /token", async () => {
    const env = makeEnv();
    const initial = await authorizeAndMintToken(env, { write: true, authMethod: "client_secret_basic" });
    const basicAuth = "Basic " + btoa(`${initial.clientId}:${initial.clientSecret}`);

    // Rotate R1 -> R2
    const r2Res = await callWorker(env, "/token", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded", Authorization: basicAuth },
      body: new URLSearchParams({ grant_type: "refresh_token", refresh_token: initial.refreshToken }).toString(),
    });
    assert.equal(r2Res.status, 200);
    const r2 = ((await r2Res.json()) as { refresh_token: string }).refresh_token;

    // Revoke using the ALREADY-ROTATED R1 -> must kill R2 as well!
    const revRes = await callWorker(env, "/revoke", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded", Authorization: basicAuth },
      body: new URLSearchParams({ token: initial.refreshToken }).toString(),
    });
    assert.equal(revRes.status, 200);

    const useR2 = await callWorker(env, "/token", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded", Authorization: basicAuth },
      body: new URLSearchParams({ grant_type: "refresh_token", refresh_token: r2 }).toString(),
    });
    assert.equal(useR2.status, 400);
    assert.equal(((await useR2.json()) as { error: string }).error, "invalid_grant");
  });

  it("triggers refresh token family revocation on replay attack and cleans expired records on alarm()", async () => {
    const { env, storeBinding } = makeEnvWithStore();
    const initial = await authorizeAndMintToken(env, { write: false });

    // Rotate R1 -> R2
    const r2Res = await callWorker(env, "/token", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "refresh_token",
        client_id: initial.clientId,
        refresh_token: initial.refreshToken,
      }).toString(),
    });
    assert.equal(r2Res.status, 200);
    const r2 = ((await r2Res.json()) as { refresh_token: string }).refresh_token;

    // Replay R1 -> rejected AND revokes R2's family
    const replayR1 = await callWorker(env, "/token", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "refresh_token",
        client_id: initial.clientId,
        refresh_token: initial.refreshToken,
      }).toString(),
    });
    assert.equal(replayR1.status, 400);

    const tryR2 = await callWorker(env, "/token", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "refresh_token",
        client_id: initial.clientId,
        refresh_token: r2,
      }).toString(),
    });
    assert.equal(tryR2.status, 400);

    // Insert expired entries and verify alarm() purges them
    const store = storeBinding.get("oauth");
    await store.put("expired:key", { ok: true }, -10);
    await store.put("live:key", { ok: true }, 600);
    await storeBinding.triggerAlarm("oauth");
    assert.equal(await store.get("expired:key"), null);
    assert.deepEqual(await store.get("live:key"), { ok: true });
    assert.ok(storeBinding.getState("oauth")!.alarmTime !== null);
  });
});
