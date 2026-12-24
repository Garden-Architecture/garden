import { createHash } from 'node:crypto';
import { z } from 'zod';

const text = z.string().min(1).max(512);
const position = z.number().int().nonnegative().safe();
const decisionTypes = ['proposal', 'option', 'plan', 'recommendation', 'resolution', 'dissent', 'evidence', 'reversal', 'plan-approval', 'observed-outcome'] as const;
const relationshipTypes = ['decides', 'implements', 'evidenced-by', 'supersedes'] as const;
const decisionRecord = z.object({ id: text, name: text, type: z.enum(decisionTypes), attributes: z.record(z.string(), z.unknown()) }).strict();
const relationship = z.object({ link_id: text, type: z.enum(relationshipTypes), from_node_id: text, to_node_id: text, direction: z.enum(['outgoing', 'incoming']) }).strict();
const evidence = z.object({ id: text, title: text, decision_id: text, decision_position: position, content_ledger: z.literal('content'), evidence_id: text, evidence_version: text, content_position: position, recorded_by: text.optional() }).strict();
const disclosure = z.object({ authority_ledger: z.literal('people'), grant: text, policy: z.literal('garden.decision.observe.v1'), purpose: text, initial_position: position, final_position: position }).strict();
const response = z.object({ tenant: text, ledger: z.literal('decision'), participant: text, position, decision: decisionRecord, relationships: z.array(relationship).max(100), evidence: z.array(evidence).max(100), complete: z.boolean(), disclosure }).strict();

export type DecisionObservation = z.infer<typeof response>;
export type DecisionObservationResult = { state: 'fresh'; value: DecisionObservation } | { state: 'unauthenticated' | 'restricted' | 'unavailable' };
export interface DecisionInterests { put(input: unknown): Promise<void>; release(id: string): Promise<void> }
export interface DecisionObservationConfig { tenant: string; participant: string; purpose: string; authority: string; expectedPolicy: string; connection: string; origin: string; allowRemote?: boolean }

// Decision interests describe demand only. The independently governed
// Decision authority remains the sole source of disclosure. Evidence stays a
// reference and is never dereferenced through Material or Content APIs.
export class ScopedDecisionObservationRuntime {
  private readonly origin: string;
  constructor(private readonly config: DecisionObservationConfig, private readonly interests: DecisionInterests, private readonly request: typeof fetch = fetch) {
    for (const value of [config.tenant, config.participant, config.purpose, config.authority, config.expectedPolicy, config.connection]) text.parse(value);
    if (config.expectedPolicy !== 'garden.decision.observe.v1') throw new Error('Unsupported Decision observation policy');
    const url = new URL(config.origin);
    const local = url.hostname === '127.0.0.1' || url.hostname === 'localhost' || url.hostname === '[::1]';
    if ((url.protocol !== 'https:' && !(local && url.protocol === 'http:')) || (!local && config.allowRemote !== true) || url.username || url.password || url.pathname !== '/' || url.search || url.hash) throw new Error('Unsupported observation origin');
    this.origin = url.origin;
  }

  private interestID(decision: string, owner = ''): string {
    return 'decision-observation:' + createHash('sha256').update(JSON.stringify([this.config.tenant, this.config.participant, this.config.purpose, this.config.authority, this.config.expectedPolicy, this.config.connection, decision, owner])).digest('hex');
  }

  async acquire(decision: string, expiresAt: Date, interestOwner = ''): Promise<DecisionObservationResult> {
    text.parse(decision);
    if (!Number.isFinite(expiresAt.getTime()) || expiresAt.getTime() <= Date.now()) throw new Error('Interest expiry required');
    if (interestOwner.length > 512) throw new Error('Interest owner too long');
    await this.interests.put({ id: this.interestID(decision, interestOwner), tenant: this.config.tenant, ledger: 'decision', root: decision, relationship: 'self', purpose: this.config.purpose, reason: 'software', expiresAt: expiresAt.toISOString() });
    const params = new URLSearchParams({ decision, authority: this.config.authority, purpose: this.config.purpose });
    try {
      const responseValue = await this.request(`${this.origin}/v1/decision-observation?${params}`, { method: 'GET', redirect: 'error', headers: { 'Garden-Connection': this.config.connection }, signal: AbortSignal.timeout(10000) });
      if (responseValue.status === 401) return { state: 'unauthenticated' };
      if (responseValue.status === 403) return { state: 'restricted' };
      if (!responseValue.ok) return { state: 'unavailable' };
      const value = response.parse(await responseValue.json());
      const consistentRelationships = value.relationships.every((link) => (link.direction === 'outgoing' && link.from_node_id === decision) || (link.direction === 'incoming' && link.to_node_id === decision));
      const uniqueLinks = new Set(value.relationships.map((link) => link.link_id)).size === value.relationships.length;
      const consistentEvidence = value.evidence.every((item) => item.decision_id === decision);
      const uniqueEvidence = new Set(value.evidence.map((item) => item.id)).size === value.evidence.length;
      if (value.tenant !== this.config.tenant || value.participant !== this.config.participant || value.decision.id !== decision || value.disclosure.grant !== this.config.authority || value.disclosure.policy !== this.config.expectedPolicy || value.disclosure.purpose !== this.config.purpose || value.disclosure.final_position < value.disclosure.initial_position || !consistentRelationships || !uniqueLinks || !consistentEvidence || !uniqueEvidence) return { state: 'unavailable' };
      return { state: 'fresh', value };
    } catch { return { state: 'unavailable' }; }
  }

  async acquireQualified(reference: { tenant: string; ledger: string; id: string }, expiresAt: Date, interestOwner = ''): Promise<DecisionObservationResult> {
    text.parse(reference.tenant); text.parse(reference.ledger); text.parse(reference.id);
    if (reference.tenant !== this.config.tenant || reference.ledger !== 'decision') return { state: 'unavailable' };
    return this.acquire(reference.id, expiresAt, interestOwner);
  }

  async release(decision: string, interestOwner = ''): Promise<void> {
    text.parse(decision);
    if (interestOwner.length > 512) throw new Error('Interest owner too long');
    await this.interests.release(this.interestID(decision, interestOwner));
  }
}
