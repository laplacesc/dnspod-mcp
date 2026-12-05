// Local stand-in for `cloudflare:workers` backed by node:sqlite so OAuthStore runs verbatim under Node tests.
import { DatabaseSync, type SQLInputValue } from "node:sqlite";

class Cursor<T = Record<string, unknown>> {
  #rows: T[];

  constructor(rows: T[]) {
    this.#rows = rows;
  }

  toArray(): T[] {
    return this.#rows;
  }

  one(): T {
    if (this.#rows.length !== 1) throw new Error(`Expected 1 row, got ${this.#rows.length}`);
    return this.#rows[0]!;
  }

  [Symbol.iterator](): Iterator<T> {
    return this.#rows[Symbol.iterator]();
  }
}

export class FakeDurableObjectState {
  #db = new DatabaseSync(":memory:");
  #alarm: number | null = null;
  storage: {
    sql: { exec: <T = Record<string, unknown>>(query: string, ...bindings: SQLInputValue[]) => Cursor<T> };
    getAlarm: () => Promise<number | null>;
    setAlarm: (at: number | Date) => Promise<void>;
    deleteAlarm: () => Promise<void>;
  };

  constructor() {
    this.storage = {
      sql: {
        exec: <T = Record<string, unknown>>(query: string, ...bindings: SQLInputValue[]): Cursor<T> => {
          if (/^\s*select\b/i.test(query)) {
            const rows = this.#db.prepare(query).all(...bindings) as T[];
            return new Cursor<T>(rows);
          }
          if (bindings.length === 0) {
            this.#db.exec(query);
            return new Cursor<T>([]);
          }
          this.#db.prepare(query).run(...bindings);
          return new Cursor<T>([]);
        },
      },
      getAlarm: async () => this.#alarm,
      setAlarm: async (at: number | Date) => {
        this.#alarm = at instanceof Date ? at.getTime() : at;
      },
      deleteAlarm: async () => {
        this.#alarm = null;
      },
    };
  }

  get alarmTime(): number | null {
    return this.#alarm;
  }

  clearAlarm(): void {
    this.#alarm = null;
  }
}

export class DurableObject<E = unknown> {
  ctx: DurableObjectState;
  env: E;

  constructor(ctx: DurableObjectState, env: E) {
    this.ctx = ctx;
    this.env = env;
  }
}

export interface AlarmCapableObject {
  alarm?: () => Promise<void> | void;
}

export interface LocalDurableObjectBinding<I> {
  idFromName: (name: string) => string;
  get: (id: string) => I;
  getState: (id?: string) => FakeDurableObjectState | undefined;
  triggerAlarm: (id?: string) => Promise<void>;
}

/** Exposes a local Durable Object class behind the standard namespace binding (idFromName + get). */
export function bindDurableObject<I extends AlarmCapableObject>(
  DOClass: new (ctx: DurableObjectState, env: Record<string, never>) => I
): LocalDurableObjectBinding<I> {
  const instances = new Map<string, { instance: I; state: FakeDurableObjectState }>();

  const ensure = (id: string) => {
    let entry = instances.get(id);
    if (!entry) {
      const state = new FakeDurableObjectState();
      const instance = new DOClass(state as unknown as DurableObjectState, {});
      entry = { instance, state };
      instances.set(id, entry);
    }
    return entry;
  };

  return {
    idFromName: (name: string) => name,
    get: (id: string) => ensure(id).instance,
    getState: (id = "oauth") => instances.get(id)?.state,
    triggerAlarm: async (id = "oauth") => {
      const entry = ensure(id);
      entry.state.clearAlarm();
      if (typeof entry.instance.alarm === "function") {
        await entry.instance.alarm();
      }
    },
  };
}
