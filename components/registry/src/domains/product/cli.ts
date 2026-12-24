import { DomainLedgerRegistry } from '../../core/ledgers/registry.js';
import { HttpPostgresLedgerAdapter } from '../../core/ledgers/http-postgres-adapter.js';
import { productLedgerManifest } from './manifest.js';
import { exportProductTree } from './export-tree.js';
import { credentialProvider } from './credential.js';
import { auditInitialIntents, prepareInitialLoad } from './identity-audit.js';
import { readFile, stat } from 'node:fs/promises';
import { sessionContext } from './session.js';
import { LocalPlanStaging } from '../../core/runtime-store/local-plan-staging.js';
import { coordinateApprovedPlan, inspectApprovedPlan } from '../../core/runtime-store/approved-plan.js';
import { WorkItemDrafts } from './work-item-draft.js';
import { ParticipantRuntime } from './participant-runtime.js';
import { createDPoPKey, OAuthDPoPClient } from './oauth-dpop.js';
import { dispatchScopedObservationCommand, isScopedObservationCommand, scopedObservationUsage } from './scoped-observation-cli.js';

// Experimental loopback participant client; authentication is always checked
// by the service. A credential is read from the environment, never arguments.
async function main(): Promise<void> {
  const tenant = process.env.GARDEN_TENANT;
  const base = process.env.GARDEN_PRODUCT_API;
  const [command, ...args] = process.argv.slice(2);
  if (command === 'dpop-init' && args.length === 1) {
    await createDPoPKey(args[0]!);
    process.stdout.write('Participant DPoP key created.\n');
    return;
  }
  if (command !== undefined && isScopedObservationCommand(command)) {
    const result = await dispatchScopedObservationCommand(command, args, process.env);
    process.stdout.write(JSON.stringify(result) + '\n');
    return;
  }
  const localOnly = command === 'runtime-show' || command === 'runtime-draft';
  if (!tenant || (!localOnly && !base)) throw new Error('Participant credential, tenant and Product API are required');
  const registry = new DomainLedgerRegistry();
  let adapter: HttpPostgresLedgerAdapter | undefined;
  if (!localOnly) {
    const connectionId = process.env.GARDEN_CONNECTION_ID;
    const connectionPurpose = process.env.GARDEN_CONNECTION_PURPOSE;
    if (Boolean(connectionId) !== Boolean(connectionPurpose)) throw new Error('Connection identity and purpose must be configured together');
    const connection = connectionId && connectionPurpose ? { id: connectionId, purpose: connectionPurpose } : undefined;
    const mode = process.env.GARDEN_PARTICIPANT_AUTH ?? 'legacy';
    if (mode === 'oidc-dpop') {
      const required = (name: string): string => { const value = process.env[name]; if (!value) throw new Error(`${name} is required`); return value; };
      const config = { issuer: required('GARDEN_OIDC_ISSUER'), clientId: required('GARDEN_OIDC_CLIENT_ID'), clientSecretFile: required('GARDEN_OIDC_CLIENT_SECRET_FILE'), keyFile: required('GARDEN_OIDC_DPOP_KEY'), scope: required('GARDEN_OIDC_SCOPE'), allowSyntheticLoopback: process.env.GARDEN_OIDC_SYNTHETIC_LOOPBACK === '1' };
      // Discovery is part of a remote request, not construction of the local
      // runtime. An unavailable issuer must allow retained state to be marked
      // stale rather than preventing the participant from opening it.
      let client: Promise<OAuthDPoPClient> | undefined;
      const authenticatedRequest = async (url: string, init: RequestInit): Promise<Response> => {
        client ??= OAuthDPoPClient.create(config).catch((error: unknown) => { client = undefined; throw error; });
        return (await client).request(url, init);
      };
      adapter = new HttpPostgresLedgerAdapter(productLedgerManifest, base!, async () => { throw new Error('Bearer downgrade denied'); }, { allowRemote: process.env.GARDEN_LEDGER_ALLOW_REMOTE === '1', authenticatedRequest, connection });
    } else if (mode === 'legacy') {
      adapter = new HttpPostgresLedgerAdapter(productLedgerManifest, base!, credentialProvider(process.env, base!), { allowRemote: process.env.GARDEN_LEDGER_ALLOW_REMOTE === '1', connection });
    } else throw new Error('Unsupported participant authentication mode');
  }
  if (adapter) registry.install(adapter);
  const ledger = () => { if (!adapter) throw new Error('Hosted Ledger adapter unavailable'); return adapter; };
  // This label partitions local files only; the hosted service authenticates
  // the credential and never derives authority from this environment value.
  const context = { actorId: process.env.GARDEN_PARTICIPANT_CACHE_ID ?? '', tenantId: tenant, namespaceId: 'product', correlationId: 'participant-cli', capabilities: [] };
  const unwrap = <T>(result: { ok: true; value: T } | { ok: false }): T => { if (!result.ok) throw new Error('Product request rejected or unavailable'); return result.value; };
  const runtime = (productId: string, workItemId?: string) => {
    const stateDirectory = process.env.GARDEN_PARTICIPANT_STATE_DIR;
    if (!stateDirectory) throw new Error('Participant state directory is required');
    return new ParticipantRuntime(registry, context, productId, workItemId, stateDirectory);
  };
  const drafts = (productId: string, workItemId: string) => {
    const directory = process.env.GARDEN_PARTICIPANT_STATE_DIR;
    if (!directory) throw new Error('Participant state directory is required');
    const partition = JSON.stringify([tenant, context.actorId, productId]);
    return new WorkItemDrafts(directory, partition, workItemId, runtime(productId, workItemId), registry, context);
  };
  let value: unknown;
  if (command === 'tree' && (args.length === 1 || args.length === 2)) {
    const position = args[1] === undefined ? undefined : Number(args[1]);
    if (args[1] !== undefined && !/^(0|[1-9][0-9]*)$/.test(args[1])) throw new Error('Invalid recorded position');
    const observe = process.env.GARDEN_PRODUCT_OBSERVE_GRANT;
    value = await exportProductTree(registry, context, args[0]!, position, observe ? {authority:observe,purpose:'organisation-navigation'} : undefined);
  } else if (command === 'session' && (args.length === 1 || args.length === 2)) {
    value = sessionContext(await exportProductTree(registry, context, args[0]!), args[1]);
  } else if (command === 'runtime-refresh' && (args.length === 1 || args.length === 2)) {
    value = await runtime(args[0]!, args[1]).refresh();
  } else if (command === 'runtime-show' && (args.length === 1 || args.length === 2)) {
    const retained = await runtime(args[0]!, args[1]).cached();
    if (!retained) throw new Error('No retained participant working set');
    value = retained;
  } else if (command === 'runtime-draft' && args.length === 2) {
    let description = '';
    for await (const chunk of process.stdin) {
      description += String(chunk);
      if (Buffer.byteLength(description) > 16384) throw new Error('Draft input too large');
    }
    value = await drafts(args[0]!, args[1]!).capture(description);
  } else if (command === 'runtime-draft-plan' && (args.length === 3 || args.length === 4)) {
    const reviewed = args[3] === undefined ? undefined : Number(args[3]);
    if (reviewed !== undefined && (!/^(0|[1-9][0-9]*)$/.test(args[3]!) || !Number.isSafeInteger(reviewed))) throw new Error('Invalid reviewed position');
    value = await drafts(args[0]!, args[1]!).plan(args[2]!, reviewed);
  } else if (command === 'tree-version' && args.length === 2) {
    const current = await exportProductTree(registry, context, args[0]!);
    const version = current.versionReferences.find((item) => item.id === args[1] && item.type === 'product-tree-version');
    if (!version || !Number.isSafeInteger(version.data.basisPosition) || Number(version.data.basisPosition) < 0) throw new Error('Product Tree Version unavailable');
    const historical = await exportProductTree(registry, context, args[0]!, Number(version.data.basisPosition));
    value = { version, position: historical.position, snapshot: historical.snapshot };
  } else if (command === 'inspect-receipt' && args.length === 2) {
    value = await inspectApprovedPlan(registry, { ledgerId: 'product', planId: args[0]!, planHash: args[1]!, context });
  } else if (command === 'node' && args.length === 1) {
    value = unwrap(await ledger().read({ id: args[0] }, context));
  } else if (command === 'material-stage' && args.length === 1) {
    const info = await stat(args[0]!);
    if (!info.isFile() || info.size > 8 * 1024 * 1024) throw new Error('Material file unavailable or too large');
    value = unwrap(await ledger().stageMaterial(await readFile(args[0]!)));
  } else if (command === 'material-content' && args.length === 1) {
    const content = unwrap(await ledger().materialContent(args[0]!));
    if (!Buffer.isBuffer(content)) throw new Error('Material content unavailable');
    process.stdout.write(content);
    return;
  } else if ((command === 'plan' || command === 'identity-audit' || command === 'identity-audit-plan' || command === 'prepare-initial-load') && args.length === 0) {
    let input = '';
    for await (const chunk of process.stdin) { input += String(chunk); if (Buffer.byteLength(input) > 1048576) throw new Error('Plan input too large'); }
    const parsed: unknown = JSON.parse(input);
    const active = ledger();
    value = command === 'plan' ? unwrap(await active.plan(parsed, context)) : command === 'identity-audit' ? unwrap(await active.auditIdentities(parsed)) : command === 'identity-audit-plan' ? await auditInitialIntents(active, parsed, tenant) : await prepareInitialLoad(active, parsed, context);
  } else if (command === 'runtime-reconcile-outcome' && args.length === 5) {
    const [planId, planHash, actor, grant, purpose] = args as [string, string, string, string, string];
    const stateDirectory = process.env.GARDEN_PARTICIPANT_STATE_DIR;
    if (!stateDirectory || !context.actorId) throw new Error('Participant state directory and cache identity are required');
    const partition = JSON.stringify([tenant, context.namespaceId, context.actorId, base, process.env.GARDEN_CONNECTION_ID, process.env.GARDEN_CONNECTION_PURPOSE, process.env.GARDEN_PARTICIPANT_AUTH ?? 'legacy', process.env.GARDEN_OIDC_ISSUER, process.env.GARDEN_OIDC_CLIENT_ID]);
    const staging = new LocalPlanStaging(stateDirectory, partition);
    const id = staging.stagedId('product', planId);
    if (!await staging.getWriteStatus(id)) throw new Error('Local provisional attempt unavailable');
    const response = await ledger().planOutcome({ Actor: actor, Tenant: tenant, Action: 'reconcile', Target: 'product', Purpose: purpose, PlanID: planId, PlanHash: planHash, Authority: grant });
    if (!response.ok) {
      value = { state: response.error.code === 'restricted' ? 'restricted' : 'unknown', stagingId: id };
    } else {
      const outcome = response.value as { tenant?: unknown; ledger?: unknown; plan_id?: unknown; plan_hash?: unknown; state?: unknown; operation?: unknown };
      const matching = outcome?.tenant === tenant && outcome.ledger === 'product' && outcome.plan_id === planId && outcome.plan_hash === planHash;
      if (matching && outcome.state === 'committed') await staging.reconcile(id, async () => outcome.operation);
      else if (matching && outcome.state === 'stale-non-effect') await staging.reconcileStale(id, tenant, async () => response.value);
      value = matching && (outcome.state === 'committed' || outcome.state === 'stale-non-effect') ? await staging.getWriteStatus(id) : { state: 'unknown', stagingId: id };
    }
  } else if (command === 'runtime-apply' && args.length === 3) {
    const [planId, planHash, approvalId] = args as [string, string, string];
    const stateDirectory = process.env.GARDEN_PARTICIPANT_STATE_DIR;
    if (!stateDirectory || !context.actorId) throw new Error('Participant state directory and cache identity are required');
    const partition = JSON.stringify([
      context.tenantId, context.namespaceId, context.actorId, base,
      process.env.GARDEN_CONNECTION_ID, process.env.GARDEN_CONNECTION_PURPOSE,
      process.env.GARDEN_PARTICIPANT_AUTH ?? 'legacy', process.env.GARDEN_OIDC_ISSUER, process.env.GARDEN_OIDC_CLIENT_ID,
    ]);
    value = await coordinateApprovedPlan(new LocalPlanStaging(stateDirectory, partition), registry, {
      ledgerId: productLedgerManifest.ledgerId, planId, planHash, approvalId, context,
    });
  } else if (command === 'apply' && args.length === 3) {
    value = unwrap(await ledger().apply({ plan_id: args[0], plan_hash: args[1], approval_id: args[2] }, context));
  } else if (command === 'history' && args.length === 1) {
    value = unwrap(await ledger().history({ plan_id: args[0] }, context));
  } else throw new Error(`Usage: session <product> [work-item] | runtime-refresh <product> [work-item] | runtime-show <product> [work-item] | runtime-draft <product> <work-item> (description on stdin) | runtime-draft-plan <product> <work-item> <draft> [reviewed-position] | tree <product> [position] | tree-version <product> <version> | node <id> | inspect-receipt <plan> <hash> | runtime-reconcile-outcome <plan> <hash> <actor> <observe-grant> <purpose> | material-stage <file> | material-content <id> | plan, identity-audit, identity-audit-plan or prepare-initial-load (JSON on stdin) | runtime-apply <plan> <hash> <authorization> | apply <plan> <hash> <authorization> | history <plan> | ${scopedObservationUsage()}`);
  process.stdout.write(JSON.stringify(value) + '\n');
}
main().catch((error: unknown) => { process.stderr.write((error instanceof Error ? error.message : 'Product request failed') + '\n'); process.exitCode = 1; });
