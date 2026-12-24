import { createHash } from 'node:crypto';
import { z } from 'zod';

const text = z.string().min(1).max(512);
const item = z.object({ id: text, name: text, type: z.enum(['product', 'goal', 'job', 'work-item']), attributes: z.record(z.string(), z.unknown()).optional() }).strict();
const disclosure = z.object({ authority_ledger: z.literal('people'), grant: text, policy: text, purpose: text, initial_position: z.number().int().nonnegative().safe(), final_position: z.number().int().nonnegative().safe() }).strict();
const response = z.object({ tenant: text, ledger: z.literal('product'), participant: text, position: z.number().int().nonnegative().safe(), node: item, children: z.array(item).max(100), complete: z.boolean(), disclosure }).strict();
const materialDisclosure = z.object({ authority_ledger: z.literal('people'), node_grant: text, node_policy: text, material_grant: text, material_policy: text, purpose: text, node_initial_position: z.number().int().nonnegative().safe(), node_final_position: z.number().int().nonnegative().safe(), material_initial_position: z.number().int().nonnegative().safe(), material_final_position: z.number().int().nonnegative().safe() }).strict();
const materialResponse = z.object({ tenant: text, ledger: z.literal('product'), participant: text, position: z.number().int().nonnegative().safe(), material: z.object({ id: text, node: text, title: text.optional(), media_type: text.optional() }).strict(), disclosure: materialDisclosure }).strict();
const materialContentResponse = z.object({ tenant: text, ledger: z.literal('product'), participant: text, position: z.number().int().nonnegative().safe(), material: z.object({ id: text, node: text, content_base64: z.string().max(11_184_812).regex(/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/) }).strict(), disclosure: materialDisclosure }).strict();
const qualifiedReference = z.object({ tenant: text, ledger: text, id: text }).strict();
const relationshipResponse = z.object({ tenant: text, ledger: z.literal('product'), participant: text, position: z.number().int().nonnegative().safe(), relationship: z.object({ id: text, type: z.literal('contributes-to'), from: qualifiedReference, to: qualifiedReference, effectiveFrom: z.string().datetime({offset:true}).optional(), effectiveUntil: z.string().datetime({offset:true}).optional() }).strict(), disclosure: z.object({ authority_ledger: z.literal('people'), node_grant: text, node_policy: text, relationship_grant: text, relationship_policy: text, purpose: text, node_initial_position: z.number().int().nonnegative().safe(), node_final_position: z.number().int().nonnegative().safe(), relationship_initial_position: z.number().int().nonnegative().safe(), relationship_final_position: z.number().int().nonnegative().safe() }).strict() }).strict();
export type ScopedObservation = z.infer<typeof response>;
export type ScopedObservationResult = { state: 'fresh'; value: ScopedObservation } | { state: 'unauthenticated' | 'restricted' | 'unavailable' };
export type ScopedMaterialResult = { state: 'fresh'; value: z.infer<typeof materialResponse> } | { state: 'unauthenticated' | 'restricted' | 'unavailable' };
export type ScopedMaterialContentResult = { state: 'fresh'; value: z.infer<typeof materialContentResponse> } | { state: 'unauthenticated' | 'restricted' | 'unavailable' };
export type ScopedContributionResult = { state: 'fresh'; value: z.infer<typeof relationshipResponse> } | { state: 'unauthenticated' | 'restricted' | 'unavailable' };

// Interest storage is participant-local context, never proof of disclosure authority.
export interface ObservationInterests {
  put(input: unknown): Promise<void>;
  release(id: string): Promise<void>;
}
export interface ScopedObservationConfig {
  tenant: string;
  product: string;
  participant: string;
  purpose: string;
  authority: string;
  expectedPolicy: string;
  connection: string;
  origin: string;
  allowRemote?: boolean;
}

// The caller supplies an authenticated transport. This Runtime does not mint
// credentials, authenticate participants, grant authority or fall back to the
// Ledger-wide read API. It keeps only explicit interests and one response at a
// time. Responses at different positions are not an atomic combined view.
export class ScopedObservationRuntime {
  private readonly origin: string;
  constructor(private readonly config: ScopedObservationConfig, private readonly interests: ObservationInterests, private readonly request: (url: string, init: RequestInit) => Promise<Response>) {
    for (const v of [config.tenant, config.product, config.participant, config.purpose, config.authority, config.connection]) text.parse(v);
    text.parse(config.expectedPolicy);
    const u = new URL(config.origin);
    const local = ['127.0.0.1', 'localhost', '[::1]'].includes(u.hostname);
    if ((u.protocol !== 'https:' && !(local && u.protocol === 'http:')) || (!local && config.allowRemote !== true) || u.username || u.password || u.pathname !== '/' || u.search || u.hash) throw new Error('Unsupported observation origin');
    this.origin = u.origin;
  }
  private interestID(node: string): string {
    return 'product-observation:' + createHash('sha256').update(JSON.stringify([this.config.tenant, this.config.participant, this.config.product, this.config.purpose, this.config.authority, this.config.expectedPolicy ?? '', this.config.connection, node])).digest('hex');
  }
  private contributionInterestID(relationship: string, authority: string, policy: string): string {
    return 'product-contribution:' + createHash('sha256').update(JSON.stringify([this.config.tenant,this.config.participant,this.config.product,this.config.purpose,this.config.authority,this.config.expectedPolicy,this.config.connection,relationship,authority,policy])).digest('hex');
  }
  async acquire(node: string, expiresAt: Date): Promise<ScopedObservationResult> {
    text.parse(node);
    if (!Number.isFinite(expiresAt.getTime()) || expiresAt.getTime() <= Date.now()) throw new Error('Interest expiry required');
    await this.interests.put({ id: this.interestID(node), tenant: this.config.tenant, ledger: 'product', root: node, relationship: 'contains', purpose: this.config.purpose, reason: 'software', expiresAt: expiresAt.toISOString() });
    const params = new URLSearchParams({ product: this.config.product, node, authority: this.config.authority, purpose: this.config.purpose });
    try {
      const r = await this.request(`${this.origin}/v1/product-observation?${params}`, { method: 'GET', redirect: 'error', headers: { 'Garden-Connection': this.config.connection }, signal: AbortSignal.timeout(10000) });
      if (r.status === 401) return { state: 'unauthenticated' };
      if (r.status === 403) return { state: 'restricted' };
      if (!r.ok) return { state: 'unavailable' };
      const value = response.parse(await r.json());
      if (value.tenant !== this.config.tenant || value.participant !== this.config.participant || value.node.id !== node || value.disclosure.policy !== this.config.expectedPolicy || value.disclosure.grant !== this.config.authority || value.disclosure.purpose !== this.config.purpose || value.disclosure.final_position < value.disclosure.initial_position || new Set(value.children.map((c) => c.id)).size !== value.children.length || value.children.some((c) => c.id === node)) return { state: 'unavailable' };
      return { state: 'fresh', value };
    } catch { return { state: 'unavailable' }; }
  }
  async release(node: string): Promise<void> { text.parse(node); await this.interests.release(this.interestID(node)); }

  // This read discloses only metadata for an explicitly selected Material.
  // A separate governed Material grant is required in addition to the node
  // grant. No content, implicit discovery, or broad-Ledger fallback is used.
  async acquireMaterial(node: string, material: string, authority: string, expectedPolicy: string): Promise<ScopedMaterialResult> {
    for (const v of [node, material, authority, expectedPolicy]) text.parse(v);
    const params = new URLSearchParams({ product: this.config.product, node, material, node_authority: this.config.authority, material_authority: authority, purpose: this.config.purpose });
    try {
      const r = await this.request(`${this.origin}/v1/product-material-observation?${params}`, { method: 'GET', redirect: 'error', headers: { 'Garden-Connection': this.config.connection }, signal: AbortSignal.timeout(10000) });
      if (r.status === 401) return { state: 'unauthenticated' };
      if (r.status === 403) return { state: 'restricted' };
      if (!r.ok) return { state: 'unavailable' };
      const value = materialResponse.parse(await r.json());
      const d = value.disclosure;
      if (value.tenant !== this.config.tenant || value.participant !== this.config.participant || value.material.id !== material || value.material.node !== node || d.node_grant !== this.config.authority || d.node_policy !== this.config.expectedPolicy || d.material_grant !== authority || d.material_policy !== expectedPolicy || d.purpose !== this.config.purpose || d.node_final_position < d.node_initial_position || d.material_final_position < d.material_initial_position) return { state: 'unavailable' };
      return { state: 'fresh', value };
    } catch { return { state: 'unavailable' }; }
  }
  async acquireMaterialContent(node: string, material: string, authority: string, expectedPolicy: string): Promise<ScopedMaterialContentResult> {
    for (const v of [node, material, authority, expectedPolicy]) text.parse(v);
    const params = new URLSearchParams({ product: this.config.product, node, material, node_authority: this.config.authority, material_authority: authority, purpose: this.config.purpose });
    try {
      const r = await this.request(`${this.origin}/v1/product-material-content-observation?${params}`, { method: 'GET', redirect: 'error', headers: { 'Garden-Connection': this.config.connection }, signal: AbortSignal.timeout(10000) });
      if (r.status === 401) return { state: 'unauthenticated' };
      if (r.status === 403) return { state: 'restricted' };
      if (!r.ok) return { state: 'unavailable' };
      const value = materialContentResponse.parse(await r.json());
      const d = value.disclosure;
      if (value.tenant !== this.config.tenant || value.participant !== this.config.participant || value.material.id !== material || value.material.node !== node || d.node_grant !== this.config.authority || d.node_policy !== this.config.expectedPolicy || d.material_grant !== authority || d.material_policy !== expectedPolicy || d.purpose !== this.config.purpose || d.node_final_position < d.node_initial_position || d.material_final_position < d.material_initial_position) return { state: 'unavailable' };
      return { state: 'fresh', value };
    } catch { return { state: 'unavailable' }; }
  }
  // The returned target is a qualified reference, not permission to read it
  // or evidence that it exists in the independently authoritative Ledger.
  async acquireContribution(relationship: string, authority: string, expectedPolicy: string, expiresAt?: Date): Promise<ScopedContributionResult> {
    for (const v of [relationship, authority, expectedPolicy]) text.parse(v);
    if (expiresAt !== undefined) {
      if (!Number.isFinite(expiresAt.getTime()) || expiresAt.getTime() <= Date.now()) throw new Error('Interest expiry required');
      await this.interests.put({ id:this.contributionInterestID(relationship,authority,expectedPolicy), tenant:this.config.tenant, ledger:'product', root:relationship, relationship:'self', purpose:this.config.purpose, reason:'software', expiresAt:expiresAt.toISOString() });
    }
    const params = new URLSearchParams({ product: this.config.product, node: this.config.product, relationship, node_authority: this.config.authority, relationship_authority: authority, purpose: this.config.purpose });
    try {
      const r = await this.request(`${this.origin}/v1/product-contribution-observation?${params}`, { method: 'GET', redirect: 'error', headers: { 'Garden-Connection': this.config.connection }, signal: AbortSignal.timeout(10000) });
      if (r.status === 401) return { state: 'unauthenticated' };
      if (r.status === 403) return { state: 'restricted' };
      if (!r.ok) return { state: 'unavailable' };
      const value = relationshipResponse.parse(await r.json()); const d = value.disclosure; const rel = value.relationship;
      if (value.tenant !== this.config.tenant || value.participant !== this.config.participant || rel.id !== relationship || rel.from.tenant !== this.config.tenant || rel.from.ledger !== 'product' || rel.from.id !== this.config.product || rel.to.ledger !== 'organisation' || d.node_grant !== this.config.authority || d.node_policy !== this.config.expectedPolicy || d.relationship_grant !== authority || d.relationship_policy !== expectedPolicy || d.purpose !== this.config.purpose || d.node_final_position < d.node_initial_position || d.relationship_final_position < d.relationship_initial_position) return { state: 'unavailable' };
      return { state: 'fresh', value };
    } catch { return { state: 'unavailable' }; }
  }
  async releaseContribution(relationship:string,authority:string,expectedPolicy:string):Promise<void> {
    for (const v of [relationship,authority,expectedPolicy]) text.parse(v);
    await this.interests.release(this.contributionInterestID(relationship,authority,expectedPolicy));
  }
}
