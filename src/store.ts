// Strongly consistent OAuth state (clients, nonces, codes, refresh tokens, rate limits)
// in one SQLite-backed Durable Object. Every SQL section executes synchronously before any await.
import { DurableObject } from "cloudflare:workers";

const CLEANUP_INTERVAL_MS = 3600 * 1000;

export interface RateLimitRule {
  key: string;
  limit: number;
  window: number;
}

export type AuthMethod = "none" | "client_secret_post" | "client_secret_basic";

export interface ClientRecord {
  client_name: string;
  redirect_uris: string[];
  token_endpoint_auth_method: AuthMethod;
  grant_types: string[];
  secret_hash: string | null;
}

export interface NonceRecord {
  client_id: string;
  redirect_uri: string;
  challenge: string;
  state: string | null;
  resource: string;
}

export interface CodeRecord {
  client_id: string;
  redirect_uri: string;
  challenge: string;
  scope: string;
  resource: string;
}

export interface RefreshTokenRecord {
  client_id: string;
  scope: string;
  gen: string;
  family: string;
  resource: string;
}

interface UsedRefreshRecord {
  family: string;
  client_id: string;
}

interface FamilyRecord {
  hash: string;
}

export class OAuthStore extends DurableObject<unknown> {
  private readonly sql: SqlStorage;

  constructor(ctx: DurableObjectState, env: unknown) {
    super(ctx, env);
    this.sql = ctx.storage.sql;
    this.sql.exec(`
      CREATE TABLE IF NOT EXISTS entries (key TEXT PRIMARY KEY, value TEXT NOT NULL, exp INTEGER NOT NULL);
      CREATE INDEX IF NOT EXISTS entries_exp ON entries (exp);
      CREATE TABLE IF NOT EXISTS hits (key TEXT PRIMARY KEY, count INTEGER NOT NULL, reset INTEGER NOT NULL);
    `);
  }

  get(key: string): unknown {
    const t = Math.floor(Date.now() / 1000);
    const row = this.sql
      .exec<{ value: string }>("SELECT value FROM entries WHERE key = ? AND exp > ?", key, t)
      .toArray()[0];
    return row ? JSON.parse(row.value) : null;
  }

  getClient(clientId: string): ClientRecord | null {
    return this.get("client:" + clientId) as ClientRecord | null;
  }

  getLiveRefresh(hash: string): RefreshTokenRecord | null {
    return this.get("rt:" + hash) as RefreshTokenRecord | null;
  }

  takeNonce(hash: string): NonceRecord | null {
    return this.take("nonce:" + hash) as NonceRecord | null;
  }

  takeCode(hash: string): CodeRecord | null {
    return this.take("code:" + hash) as CodeRecord | null;
  }

  async put(key: string, value: unknown, ttlSeconds: number): Promise<void> {
    this.#set(key, value, ttlSeconds);
    await this.#scheduleCleanup();
  }

  /** Registers a client if total live clients are below `maxClients`. Returns false when capacity is full. */
  async putClient(clientId: string, value: unknown, ttlSeconds: number, maxClients: number): Promise<boolean> {
    const t = Math.floor(Date.now() / 1000);
    this.sql.exec("DELETE FROM entries WHERE key LIKE 'client:%' AND exp <= ?", t);
    const row = this.sql
      .exec<{ n: number }>("SELECT COUNT(*) AS n FROM entries WHERE key LIKE 'client:%' AND exp > ?", t)
      .one();
    if ((row?.n ?? 0) >= maxClients) return false;
    this.#set("client:" + clientId, value, ttlSeconds);
    await this.#scheduleCleanup();
    return true;
  }

  /** Extends the expiry of a live entry. */
  touch(key: string, ttlSeconds: number): void {
    const t = Math.floor(Date.now() / 1000);
    this.sql.exec("UPDATE entries SET exp = ? WHERE key = ? AND exp > ?", t + ttlSeconds, key, t);
  }

  /** Atomically reads and deletes a live entry (one-time authorization codes & CSRF nonces). */
  take(key: string): unknown {
    const value = this.get(key);
    if (value !== null) this.delete(key);
    return value;
  }

  delete(key: string): void {
    this.sql.exec("DELETE FROM entries WHERE key = ?", key);
  }

  /**
   * Fixed-window rate limiting. If any rule is exhausted, returns seconds until reset without counting;
   * otherwise records one hit against every rule and returns 0.
   */
  async hit(rules: RateLimitRule[]): Promise<number> {
    const t = Math.floor(Date.now() / 1000);
    const rows = rules.map(({ key }) =>
      this.sql.exec<{ count: number; reset: number }>("SELECT count, reset FROM hits WHERE key = ? AND reset > ?", key, t).toArray()[0]
    );
    const wait = rules.reduce((w, { limit }, i) => {
      const row = rows[i];
      return row && row.count >= limit ? Math.max(w, row.reset - t) : w;
    }, 0);
    if (wait > 0) return wait;

    rules.forEach(({ key, window }, i) => {
      const row = rows[i];
      this.sql.exec(
        "INSERT OR REPLACE INTO hits (key, count, reset) VALUES (?, ?, ?)",
        key,
        row ? row.count + 1 : 1,
        row ? row.reset : t + window
      );
    });
    await this.#scheduleCleanup();
    return 0;
  }

  // ---------- refresh tokens (RFC 9700 §4.14.2: rotation with reuse detection) ----------
  // rt:<hash>     live refresh token { client_id, scope, gen, family, resource }
  // rtused:<hash> consumed refresh token { family, client_id }
  // fam:<family>  { hash } of the family's currently live refresh token

  async putRefresh(hash: string, value: RefreshTokenRecord, ttlSeconds: number): Promise<void> {
    this.#set("rt:" + hash, value, ttlSeconds);
    this.#set("fam:" + value.family, { hash } satisfies FamilyRecord, ttlSeconds);
    await this.#scheduleCleanup();
  }

  /**
   * Verifies `clientId` ownership BEFORE consuming a live refresh token.
   * - If the live token belongs to another client, returns null WITHOUT deleting it.
   * - If the token was already consumed, revokes its entire token family.
   */
  consumeRefresh(hash: string, clientId: string, ttlSeconds: number): RefreshTokenRecord | null {
    const live = this.getLiveRefresh(hash);
    if (live) {
      if (live.client_id !== clientId) return null;
      this.delete("rt:" + hash);
      this.#set("rtused:" + hash, { family: live.family, client_id: live.client_id } satisfies UsedRefreshRecord, ttlSeconds);
      return live;
    }
    const used = this.get("rtused:" + hash) as UsedRefreshRecord | null;
    if (used) this.#revokeFamily(used.family);
    return null;
  }

  /** Revokes the refresh token's entire family if either the live or rotated record belongs to `clientId`. */
  revokeRefresh(hash: string, clientId: string): void {
    const live = this.getLiveRefresh(hash);
    if (live) {
      if (live.client_id === clientId) this.#revokeFamily(live.family);
      return;
    }
    const used = this.get("rtused:" + hash) as UsedRefreshRecord | null;
    if (used && used.client_id === clientId) {
      this.#revokeFamily(used.family);
    }
  }

  override async alarm(): Promise<void> {
    const t = Math.floor(Date.now() / 1000);
    this.sql.exec("DELETE FROM entries WHERE exp <= ?", t);
    this.sql.exec("DELETE FROM hits WHERE reset <= ?", t);
    const left = this.sql
      .exec<{ n: number }>("SELECT (SELECT COUNT(*) FROM entries) + (SELECT COUNT(*) FROM hits) AS n")
      .one();
    if ((left?.n ?? 0) > 0) {
      await this.ctx.storage.setAlarm(Date.now() + CLEANUP_INTERVAL_MS);
    }
  }

  #set(key: string, value: unknown, ttlSeconds: number): void {
    const t = Math.floor(Date.now() / 1000);
    this.sql.exec("INSERT OR REPLACE INTO entries (key, value, exp) VALUES (?, ?, ?)", key, JSON.stringify(value), t + ttlSeconds);
  }

  #revokeFamily(family: string): void {
    const live = this.take("fam:" + family) as FamilyRecord | null;
    if (live) this.delete("rt:" + live.hash);
  }

  async #scheduleCleanup(): Promise<void> {
    if ((await this.ctx.storage.getAlarm()) === null) {
      await this.ctx.storage.setAlarm(Date.now() + CLEANUP_INTERVAL_MS);
    }
  }
}
