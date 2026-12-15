import { z } from 'zod';
import type { LedgerResult } from '../ledgers/contract.js';
import { LocalJsonStore } from './local-json-store.js';

const identity = z.string().min(1);
const cursor = z.object({ version: z.literal('1'), tenant: identity, ledger: identity, node: identity, position: z.number().int().nonnegative().safe(), anchor: identity }).strict();
const node = z.object({ node_id: identity, title: z.string(), meta: z.record(z.string(), z.unknown()).optional() }).strict();
const change = z.object({ kind: z.enum(['CreateNode', 'AmendNode', 'RetireNode']), namespace_id: z.string().optional(), payload: z.record(z.string(), z.unknown()) }).strict();
const event = z.object({ position: z.number().int().positive().safe(), operation_id: identity, plan_id: identity, plan_hash: identity, actor_id: identity, recorded_at: identity, changes: z.array(change).min(1) }).strict();
const page = z.object({ version: z.literal('1'), cursor, watermark: z.number().int().nonnegative().safe(), complete: z.boolean(), node: node.optional(), events: z.array(event) }).strict();
const retained = z.object({ cursor, node: node.nullable(), state: z.enum(['fresh', 'stale', 'restricted']), complete: z.boolean() }).strict();
type Retained = z.infer<typeof retained>;

// One owner per local working-set key. Each page and cursor are retained in a
// single record; cross-process concurrent writers are not yet supported.
// The request port must reach the authenticated authoritative Ledger.
export class LocalNodeSync {
  private readonly store: LocalJsonStore;
  private readonly key: string;
  constructor(directory: string, private readonly target: { tenant: string; ledger: string; node: string; authority: string; purpose: string }, private readonly request: (input: unknown) => Promise<LedgerResult<unknown>>) {
    if (Object.values(target).some((v) => !v)) throw new Error('Qualified context required');
    this.store = new LocalJsonStore(directory);
    this.key = JSON.stringify(['node-sync-v1', target.tenant, target.ledger, target.node]);
  }
  private async load(): Promise<Retained | undefined> {
    const value = await this.store.read(this.key);
    return value === undefined ? undefined : retained.parse(value);
  }
  async read(): Promise<Retained | undefined> {
    const value = await this.load();
    return value?.state === 'restricted' ? { ...value, node: null } : value?.state === 'fresh' ? { ...value, state: 'stale' } : value;
  }
  async sync(): Promise<Retained | undefined> {
    const current = await this.load();
    const response = await this.request({ node: this.target.node, authority: this.target.authority, purpose: this.target.purpose, ...(current ? { cursor: current.cursor } : {}) });
    if (!response.ok) {
      if (!current) return undefined;
      const next: Retained = { ...current, state: response.error.code === 'restricted' ? 'restricted' : 'stale' };
      await this.store.write(this.key, next); return next.state === 'restricted' ? { ...next, node: null } : next;
    }
    const result = page.parse(response.value);
    const c = result.cursor;
    if (c.tenant !== this.target.tenant || c.ledger !== this.target.ledger || c.node !== this.target.node || c.position > result.watermark || result.complete !== (c.position === result.watermark)) throw new Error('Unqualified history page');
    let value = current?.node ?? null;
    if (!current) {
      if (!result.node || result.node.node_id !== this.target.node || result.events.length !== 0 || !result.complete) throw new Error('Invalid initial context');
      value = result.node;
    } else {
      if (result.node || c.position < current.cursor.position || (c.position === current.cursor.position && c.anchor !== current.cursor.anchor)) throw new Error('Invalid continuation');
      let previous = current.cursor.position;
      for (const item of result.events) {
        if (item.position <= previous || item.position > c.position) throw new Error('Out-of-order history');
        previous = item.position;
        for (const change of item.changes) {
          if (change.payload.node_id !== this.target.node) throw new Error('Wrong history target');
          if (change.kind === 'RetireNode') value = null;
          else value = node.parse({ node_id: change.payload.node_id, title: change.payload.title, meta: change.payload.meta });
        }
      }
    }
    const next: Retained = { cursor: c, node: value, state: result.complete ? 'fresh' : 'stale', complete: result.complete };
    await this.store.write(this.key, next); return next;
  }
}
