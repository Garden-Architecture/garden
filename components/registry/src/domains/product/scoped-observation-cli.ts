import { lstat, readFile } from 'node:fs/promises';
import { isAbsolute } from 'node:path';
import { z } from 'zod';
import { LocalInterests } from '../../core/runtime-store/interests.js';
import { credentialProvider, type ScopedObservationTarget } from './credential.js';
import { ScopedObservationRuntime } from './scoped-observation-runtime.js';
import { acquireContributionContext } from './scoped-contribution-context.js';
import { ScopedOrganisationObservationRuntime } from '../organisation/scoped-observation-runtime.js';
import { ScopedDecisionObservationRuntime } from '../decision/scoped-observation-runtime.js';

const text = z.string().min(1).max(512);
const exactDecisionText = text.refine((value) => value !== '*' && value.trim() === value);
const decisionPurpose = z.string().min(1).max(256).refine((value) => value !== '*' && value.trim() === value);
const targetFields = {
  credential_id: text,
  connection_id: text,
  grant_id: text,
  target_resource: text,
  policy_version: text,
  allowed_resources: z.array(text).max(100).optional(),
  allowed_increments: z.array(text).max(10).optional(),
};
const productTargetSchema = z.object({ target_ledger: z.literal('product'), scopes: z.array(z.literal('ledger.observe-product:product')).length(1), ...targetFields }).strict();
const organisationTargetSchema = z.object({ target_ledger: z.literal('organisation'), scopes: z.array(z.literal('ledger.observe-entity:organisation')).length(1), ...targetFields }).strict();
const decisionTargetSchema = z.object({
  target_ledger: z.literal('decision'),
  credential_id: text,
  connection_id: text,
  grant_id: text,
  scopes: z.array(z.literal('ledger.observe-decision:decision')).length(1),
  target_resource: exactDecisionText,
  purpose: decisionPurpose,
  policy_version: z.literal('garden.decision.observe.v1'),
}).strict();
export const scopedObservationBindingSchema = z.object({
  version: z.literal('garden.scoped-observation.binding.v1'),
  tenant: text,
  participant: text,
  subject: text,
  issuer: text,
  audience: text,
  purpose: text,
  expires: z.number().int().positive().safe(),
  algorithm: z.enum(['Ed25519', 'ML-DSA-65']),
  fingerprint: text,
  participant_public_key: text,
  product: productTargetSchema,
  organisation: organisationTargetSchema,
  decision: decisionTargetSchema.optional(),
}).strict().superRefine((binding, ctx) => {
  if (binding.product.allowed_resources && !binding.product.allowed_resources.includes(binding.product.target_resource)) {
    ctx.addIssue({ code: 'custom', message: 'Product binding root is outside allowed resources' });
  }
});
export type ScopedObservationBinding = z.infer<typeof scopedObservationBindingSchema>;

const commandUsage: Record<string, string> = {
  'observe-product': 'observe-product [node-id]',
  'observe-organisation': 'observe-organisation [goal-id]',
  'observe-decision': 'observe-decision [decision-id]',
  'observe-material': 'observe-material <node-id> <material-id> <material-authority> <material-policy>',
  'observe-material-content': 'observe-material-content <node-id> <material-id> <material-authority> <material-policy>',
  'observe-contribution': 'observe-contribution <relationship-id> <relationship-authority> <relationship-policy>',
};

export function isScopedObservationCommand(command: string): boolean {
  return Object.prototype.hasOwnProperty.call(commandUsage, command);
}

export async function readScopedObservationBinding(path: string): Promise<ScopedObservationBinding> {
  if (!isAbsolute(path)) throw new Error('Scoped observation binding path must be absolute');
  const info = await lstat(path);
  if (!info.isFile() || info.isSymbolicLink() || info.size < 1 || info.size > 8192) throw new Error('Scoped observation binding unavailable');
  let raw: unknown;
  try { raw = JSON.parse(await readFile(path, 'utf8')); }
  catch { throw new Error('Invalid scoped observation binding'); }
  const parsed = scopedObservationBindingSchema.safeParse(raw);
  if (!parsed.success) throw new Error('Invalid scoped observation binding');
  return parsed.data;
}

export interface ScopedObservationCliOptions {
  fetcher?: typeof fetch;
  proofProvider?: (target: ScopedObservationTarget, origin: string) => () => Promise<string>;
}

function bindingPath(env: NodeJS.ProcessEnv): string {
  const path = env.GARDEN_PARTICIPANT_BINDING;
  if (!path) throw new Error('Scoped observation binding path is required');
  return path;
}

function originFor(env: NodeJS.ProcessEnv, name: 'GARDEN_PRODUCT_API' | 'GARDEN_ORGANISATION_API' | 'GARDEN_DECISION_API'): string {
  const origin = env[name];
  if (!origin) throw new Error(`${name} is required`);
  return origin;
}

function insist(condition: boolean, command: string): void {
  if (!condition) throw new Error(`Usage: ${commandUsage[command]}`);
}

function interestExpiry(expires: number): Date {
  const now = Date.now();
  const deadline = Math.min(now + 15 * 60_000, expires * 1000);
  if (!Number.isFinite(deadline) || deadline <= now) throw new Error('Scoped observation binding expired');
  return new Date(deadline);
}

// Scoped observation commands are dispatched before the Ledger-wide adapter is
// constructed. The binding is local configuration, never disclosure authority.
export async function dispatchScopedObservationCommand(
  command: string,
  args: string[],
  env: NodeJS.ProcessEnv,
  options: ScopedObservationCliOptions = {},
): Promise<unknown | undefined> {
  if (!isScopedObservationCommand(command)) return undefined;
  if (env.GARDEN_PARTICIPANT_AUTH && env.GARDEN_PARTICIPANT_AUTH !== 'legacy') throw new Error('Scoped observation requires participant-key authentication');
  const binding = await readScopedObservationBinding(bindingPath(env));
  if (!env.GARDEN_TENANT || env.GARDEN_TENANT !== binding.tenant) throw new Error('Participant tenant does not match scoped observation binding');
  const directory = env.GARDEN_PARTICIPANT_STATE_DIR;
  if (!directory) throw new Error('Participant state directory is required');
  const interests = new LocalInterests(directory, binding.participant);
  const fetcher = options.fetcher ?? fetch;
  const requestFor = (target: ScopedObservationTarget, origin: string): typeof fetch => {
    const proof = options.proofProvider ? options.proofProvider(target, origin) : credentialProvider(env, origin, target);
    return async (input, init) => {
      const targetUrl = input instanceof Request ? input.url : String(input);
      const headers = new Headers(init?.headers);
      headers.set('Authorization', `Bearer ${await proof()}`);
      return fetcher(targetUrl, { ...(init ?? {}), headers });
    };
  };
  const allowRemote = env.GARDEN_LEDGER_ALLOW_REMOTE === '1';
  const productRuntime = (origin: string): ScopedObservationRuntime => new ScopedObservationRuntime({
    tenant: binding.tenant,
    product: binding.product.target_resource,
    participant: binding.participant,
    purpose: binding.purpose,
    authority: binding.product.grant_id,
    expectedPolicy: binding.product.policy_version,
    connection: binding.product.connection_id,
    origin,
    allowRemote,
  }, interests, requestFor('product', origin));
  const organisationRuntime = (origin: string): ScopedOrganisationObservationRuntime => new ScopedOrganisationObservationRuntime({
    tenant: binding.tenant,
    participant: binding.participant,
    purpose: binding.purpose,
    authority: binding.organisation.grant_id,
    expectedPolicy: binding.organisation.policy_version,
    connection: binding.organisation.connection_id,
    origin,
    allowRemote,
  }, interests, requestFor('organisation', origin));
  const decisionRuntime = (origin: string): ScopedDecisionObservationRuntime => {
    if (!binding.decision) throw new Error('Decision observation binding required');
    return new ScopedDecisionObservationRuntime({
      tenant: binding.tenant,
      participant: binding.participant,
      purpose: binding.decision.purpose,
      authority: binding.decision.grant_id,
      expectedPolicy: binding.decision.policy_version,
      connection: binding.decision.connection_id,
      origin,
      allowRemote,
    }, interests, requestFor('decision', origin));
  };

  if (command === 'observe-product') {
    insist(args.length <= 1 && args.every(Boolean), command);
    const node = args[0] ?? binding.product.target_resource;
    return productRuntime(originFor(env, 'GARDEN_PRODUCT_API')).acquire(node, interestExpiry(binding.expires));
  }
  if (command === 'observe-organisation') {
    insist(args.length <= 1 && args.every(Boolean), command);
    const node = args[0] ?? binding.organisation.target_resource;
    return organisationRuntime(originFor(env, 'GARDEN_ORGANISATION_API')).acquire(node, interestExpiry(binding.expires));
  }
  if (command === 'observe-decision') {
    insist(args.length <= 1 && args.every(Boolean), command);
    if (!binding.decision) throw new Error('Decision observation binding required');
    const decision = args[0] ?? binding.decision.target_resource;
    return decisionRuntime(originFor(env, 'GARDEN_DECISION_API')).acquire(decision, interestExpiry(binding.expires));
  }
  if (command === 'observe-material' || command === 'observe-material-content') {
    insist(args.length === 4 && args.every(Boolean), command);
    const [node, material, authority, policy] = args as [string, string, string, string];
    const runtime = productRuntime(originFor(env, 'GARDEN_PRODUCT_API'));
    return command === 'observe-material' ? runtime.acquireMaterial(node, material, authority, policy) : runtime.acquireMaterialContent(node, material, authority, policy);
  }
  insist(args.length === 3 && args.every(Boolean), command);
  const [relationship, authority, policy] = args as [string, string, string];
  const productOrigin = originFor(env, 'GARDEN_PRODUCT_API');
  const organisationOrigin = originFor(env, 'GARDEN_ORGANISATION_API');
  const expiry = interestExpiry(binding.expires);
  return acquireContributionContext(productRuntime(productOrigin), organisationRuntime(organisationOrigin), relationship, authority, policy, expiry);
}

export function scopedObservationUsage(): string {
  return Object.values(commandUsage).join(' | ');
}
