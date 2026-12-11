import { describe, expect, it } from 'vitest';
import { Pool } from 'pg';
import { writeFile } from 'node:fs/promises';
import { domainLedgerManifestSchema } from '../extensions/manifest.js';
import { DomainLedgerRegistry } from './registry.js';
import { HttpPostgresLedgerAdapter } from './http-postgres-adapter.js';
import { coordinateApprovedPlan } from '../runtime-store/approved-plan.js';
import { PostgresStaging } from '../runtime-store/postgres-staging.js';
import { evaluateEvidenceFreshness } from '../../coherence/evidence-freshness.js';
import { evaluateStewardship, type StewardshipContext } from '../../coherence/stewardship.js';
import { productLedgerManifest } from '../../domains/product/manifest.js';
import { exportProductTree } from '../../domains/product/export-tree.js';
import { assembleContext } from '../context/assemble.js';
import { peopleLedgerManifest } from '../../domains/people/manifest.js';
import { decisionLedgerManifest } from '../../domains/decision/manifest.js';
import { stewardSuggestion } from '../../domains/work/model-proposal.js';
import { assembleWorkContext } from '../../domains/work/context.js';
import { compareApplicationStatus } from '../../domains/landscape/discrepancy.js';
import { discoverInventory, planMappingActivation } from '../../domains/landscape/discovery.js';
import { projectFinding } from '../context/finding-projection.js';
import { reconcileObservation } from '../../domains/landscape/reconcile.js';
import { evaluateExternalObservation } from '../../domains/landscape/availability.js';

const enabled = !!process.env.GA_DEMO_API;
describe.skipIf(!enabled)('synthetic Garden integration', () => {
  it('stages, applies and reconciles an approved change', async () => {
    const dsn = new URL(process.env.GA_DEMO_RUNTIME_DSN!);
    const schema = dsn.searchParams.get('search_path');
    if (!schema || !/^ga_demo_[a-f0-9]+$/.test(schema) || dsn.hostname !== '127.0.0.1' || dsn.pathname !== '/garden_test' || dsn.username !== 'garden_test') throw new Error('Refusing non-synthetic database');
    dsn.searchParams.delete('search_path');
    const pool = new Pool({ connectionString: dsn.toString(), options: `-c search_path=${schema}` });
    const manifest = domainLedgerManifestSchema.parse({ kind: 'domain-ledger', contractVersion: '1', ledgerId: 'target', displayName: 'Synthetic target', version: '1.0.0', schemaVersion: '1.0.0', purpose: 'Synthetic demonstration', ownedResourceTypes: ['node'] });
    const registry = new DomainLedgerRegistry();
    const credential = async () => process.env.GA_DEMO_TOKEN!;
    registry.install(new HttpPostgresLedgerAdapter(manifest, process.env.GA_DEMO_API!, credential));
    const contentManifest = domainLedgerManifestSchema.parse({ kind: 'domain-ledger', contractVersion: '1', ledgerId: 'content', displayName: 'Synthetic content', version: '1.0.0', schemaVersion: '1.0.0', purpose: 'Synthetic versioned evidence', ownedResourceTypes: ['node'] });
    registry.install(new HttpPostgresLedgerAdapter(contentManifest, process.env.GA_DEMO_CONTENT_API!, credential));
    registry.install(new HttpPostgresLedgerAdapter(productLedgerManifest, process.env.GA_DEMO_PRODUCT_API!, credential));
    registry.install(new HttpPostgresLedgerAdapter(peopleLedgerManifest, process.env.GA_DEMO_PEOPLE_API!, credential));
    registry.install(new HttpPostgresLedgerAdapter(decisionLedgerManifest, process.env.GA_DEMO_DECISION_API!, credential));
    const context = { actorId: 'not-trusted', tenantId: 'synthetic.test', namespaceId: 'synthetic', correlationId: 'synthetic', capabilities: [] };
    try {
      const store = new PostgresStaging(pool);
      await store.install();
      const subject = 'synthetic:target';
      const phase = process.env.GA_DEMO_PHASE;
      const inspect = async (recordedPosition?: number) => {
        const result = await registry.route('target', 'read', {
          from: subject, ...(recordedPosition === undefined ? {} : { position: String(recordedPosition) }),
        }, context);
        if (!result.ok) throw new Error('Relationship view unavailable');
        const view = result.value as {
          authority: StewardshipContext['source']['authority'];
          position: number;
          relationships: StewardshipContext['relationships'];
        };
        expect(view.authority).toEqual({ tenant: 'synthetic.test', ledger: 'target' });
        if (recordedPosition !== undefined) expect(view.position).toBe(recordedPosition);
        const finding = evaluateStewardship({ scope: subject, expected: true, source: { authority: view.authority, position: view.position, status: 'complete' }, relationships: view.relationships });
        return { view, finding };
      };
      const missing = { assessment: 'potential-incoherence', provenance: { sourcePosition: phase === 'seed' ? 1 : 3 } };
      const before = phase === 'correct' ? await inspect() : undefined;
      if (before) {
        expect(before.finding).toMatchObject(missing);
        // Simulated inference provides a suggestion, with no authority to
        // reuse the approval for the independently prepared correction.
        const simulated = stewardSuggestion({ subject, steward: 'synthetic:steward', relationshipId: 'link:simulated-stewardship' });
        const suggestedPlan = await registry.route('target', 'plan', simulated, context);
        if (!suggestedPlan.ok) throw new Error('Simulated proposal planning unavailable');
        const proposed = suggestedPlan.value as { id: string; hash: string };
        const denied = await registry.route('target', 'apply', { plan_id: proposed.id, plan_hash: proposed.hash, approval_id: process.env.GA_DEMO_APPROVAL! }, context);
        expect(denied.ok).toBe(false);
        expect((await inspect()).view.position).toBe(before.view.position);
        const beforeEvidence = await registry.route('content', 'read', { id: 'evidence:access-review-v1' }, context);
        const beforeApplication = await registry.route('target', 'read', { id: 'synthetic:application' }, context);
        const beforeExternal = await registry.route('target', 'read', { id: 'observation:inventory-access' }, context);
        if (!beforeEvidence.ok || !beforeApplication.ok || !beforeExternal.ok) throw new Error('Independent findings unavailable');
        const evidence = beforeEvidence.value as { authority: { tenant: string; ledger: string }; position: number; node: { node_id: string; meta: { reviewed_at: string } } };
        const application = beforeApplication.value as { authority: { tenant: string; ledger: string }; position: number; node: { node_id: string; meta: { status: string } } };
        const external = beforeExternal.value as { node: { meta: unknown } };
        expect(evaluateEvidenceFreshness({
          subject: 'decision:demo', source: { authority: evidence.authority, position: evidence.position, status: 'complete' },
          evidence: { reference: evidence.node.node_id, reviewedAt: evidence.node.meta.reviewed_at },
          evaluatedAt: '2026-01-01T12:00:00Z', reviewIntervalMs: 86400000,
        }).assessment).toBe('potential-incoherence');
        expect(compareApplicationStatus({
          garden: { authority: application.authority, position: application.position, reference: application.node.node_id, applicationId: application.node.node_id, status: application.node.meta.status },
          external: external.node.meta,
          expected: { applicationId: 'synthetic:application', source: 'synthetic-inventory', sourceId: 'external:access', mappingId: 'mapping:synthetic-inventory', mappingVersion: '1' },
          evaluatedAt: '2026-01-01T12:00:00Z', maximumAgeMs: 86400000,
        }).assessment).toBe('discrepancy');
        for (const status of ['restricted', 'unavailable', 'incomplete'] as const) {
          const uncertain = evaluateStewardship({
            scope: subject, expected: true,
            source: { authority: before.view.authority, position: before.view.position, status },
            relationships: before.view.relationships,
          });
          expect(uncertain.assessment).toBe(status === 'restricted' ? 'outside-authority' : status === 'unavailable' ? 'unavailable-information' : 'incomplete-information');
          if (status !== 'incomplete') expect(uncertain.evidence).toEqual([]);
        }
      }
      const result = await coordinateApprovedPlan(store, registry, {
        ledgerId: 'target', planId: process.env.GA_DEMO_PLAN!, planHash: process.env.GA_DEMO_HASH!,
        approvalId: process.env.GA_DEMO_APPROVAL!, context,
      });
      expect(result).toMatchObject({ state: 'confirmed', operationId: expect.any(String) });
      if (result.state !== 'confirmed') throw new Error('Authoritative receipt unavailable');
      expect(await store.getWriteStatus(result.stagingId)).toMatchObject({ state: 'confirmed', attemptCount: 1 });
      expect(await registry.route('target', 'read', { id: subject }, context)).toMatchObject({ ok: true, value: { node: { title: 'Synthetic customer access' } } });
      const after = await inspect();
      expect(after.view.relationships).toEqual(expect.arrayContaining([
        expect.objectContaining({ link_id: 'link:work-goal', to_node_id: 'goal:reliable-access', type: 'supports' }),
        expect.objectContaining({ link_id: 'link:work-application', to_node_id: 'synthetic:application', type: 'uses' }),
      ]));
      const workingSet = await assembleWorkContext(registry, context, subject, 'grant:manager', process.env.GA_DEMO_APPROVAL!);
      expect(workingSet.consistency).toBe('independent-ledger-reads');
      expect(workingSet.sources).toMatchObject([
        { authority: { tenant: context.tenantId, ledger: 'target' }, state: 'available', position: after.view.position },
        { authority: { tenant: context.tenantId, ledger: 'people' }, state: 'available', value: { node: {
          node_id: 'grant:manager', meta: { subject: 'synthetic:owner' },
        } } },
        { authority: { tenant: context.tenantId, ledger: 'decision' }, state: 'available', value: { node: {
          node_id: process.env.GA_DEMO_APPROVAL!, meta: {
            plan_id: process.env.GA_DEMO_PLAN!, plan_hash: process.env.GA_DEMO_HASH!, approver: 'synthetic:owner', executor: 'synthetic:operator',
          },
        } } },
      ]);
      expect(workingSet.sources[0]?.value).toEqual(after.view);
      const fiveSources = await assembleContext(registry, context, subject, [
        { ledger: 'target', purpose: 'work', query: { id: subject } },
        { ledger: 'product', purpose: 'product', query: { id: 'product:customer-access' } },
        { ledger: 'people', purpose: 'authority', query: { id: 'grant:manager' } },
        { ledger: 'decision', purpose: 'decision', query: { id: 'reference:access-evidence' } },
        { ledger: 'content', purpose: 'evidence', query: { id: 'evidence:access-review-v1' } },
      ]);
      expect(fiveSources.sources).toHaveLength(5);
      expect(fiveSources.sources.every((source) => source.state === 'available' && source.position !== undefined)).toBe(true);
      const product = await exportProductTree(registry, context, 'product:customer-access');
      expect(product.snapshot.productTree.product).toMatchObject({
        id: 'product:customer-access', goals: [{ id: 'goal:customer-access', jobs: [{ id: 'job:customer-access', workItems: [{ id: 'work:customer-access' }] }] }],
      });
      expect((fiveSources.sources[0]?.value as { node: { meta: unknown } }).node.meta).toMatchObject({
        product: 'product:customer-access', organisation_goal: 'goal:reliable-access',
      });

      const evidenceRead = await registry.route('content', 'read', { id: 'evidence:access-review-v1' }, context);
      if (!evidenceRead.ok) throw new Error('Versioned evidence unavailable');
      const evidenceView = evidenceRead.value as { authority: { tenant: string; ledger: string }; position: number; node: { node_id: string; meta: { version: string; reviewed_at: string } } };
      expect(evidenceView.node.meta.version).toBe('1');
      const evidenceReference = await registry.route('decision', 'read', { id: 'reference:access-evidence' }, context);
      expect(evidenceReference).toMatchObject({ ok: true, value: { node: { meta: {
        kind: 'decision-evidence-reference', decision_id: 'decision:demo', evidence_id: evidenceView.node.node_id,
        evidence_version: '1', content_ledger: 'content', content_position: evidenceView.position,
      } } } });
      const freshness = evaluateEvidenceFreshness({
        subject: 'decision:demo',
        source: { authority: evidenceView.authority, position: evidenceView.position, status: 'complete' },
        evidence: { reference: evidenceView.node.node_id, reviewedAt: evidenceView.node.meta.reviewed_at },
        evaluatedAt: '2026-01-01T12:00:00Z', reviewIntervalMs: 86400000,
      });
      expect(freshness).toMatchObject({ assessment: 'potential-incoherence', evidence: [{ reference: 'evidence:access-review-v1', recordedPosition: evidenceView.position }] });

      if (phase !== 'seed') {
        const application = await registry.route('target', 'read', { id: 'synthetic:application' }, context);
        if (!application.ok) throw new Error('Application observation unavailable');
        const view = application.value as { authority: { tenant: string; ledger: string }; position: number; node: { node_id: string; meta: { status: string } } };
        const externalRead = await registry.route('target', 'read', { id: 'observation:inventory-access' }, context);
        if (!externalRead.ok) throw new Error('Recorded external observation unavailable');
        const externalView = externalRead.value as { node: { meta: unknown }; position: number };
        expect(externalView.position).toBe(view.position);
        const external = externalView.node.meta;
        const discrepancy = compareApplicationStatus({
          garden: { authority: view.authority, position: view.position, reference: view.node.node_id, applicationId: view.node.node_id, status: view.node.meta.status },
          external,
          expected: { applicationId: 'synthetic:application', source: 'synthetic-inventory', sourceId: 'external:access', mappingId: 'mapping:synthetic-inventory', mappingVersion: '1' },
          evaluatedAt: '2026-01-01T12:00:00Z', maximumAgeMs: 86400000,
        });
        expect(discrepancy).toMatchObject({ assessment: 'discrepancy', evidence: {
          garden: { status: 'degraded' }, external: { status: 'available' },
        } });
        const availability = {
          scope: view.node.node_id, source: { authority: view.authority, position: view.position, status: 'complete' as const },
          observation: external as { source: string; sourceId: string; mappingId: string; mappingVersion: string; connectionId: string; observedAt: string; status: string },
          expected: { source: 'synthetic-inventory', sourceId: 'external:access', mappingId: 'mapping:synthetic-inventory', mappingVersion: '1', connectionId: 'connection:synthetic-inventory' },
        };
        expect(evaluateExternalObservation({ ...availability, evaluatedAt: '2026-01-01T12:00:00Z', maximumAgeMs: 86400000 }).assessment).toBe('no-identified-incoherence');
        expect(evaluateExternalObservation({ ...availability, evaluatedAt: '2026-02-01T12:00:00Z', maximumAgeMs: 86400000 })).toMatchObject({ assessment: 'temporal-discrepancy' });
        expect(evaluateExternalObservation({ ...availability, source: { authority: view.authority, position: view.position, status: 'restricted' }, evaluatedAt: '2026-01-01T12:00:00Z', maximumAgeMs: 86400000 })).toMatchObject({ assessment: 'outside-authority', evidence: [] });
      }
      if (phase === 'restart') {
        const mapping = await registry.route('target', 'read', { id: 'mapping:synthetic-inventory' }, context);
        expect(mapping).toMatchObject({ ok: true, value: { node: { meta: {
          kind: 'landscape-mapping', mapping: { id: 'mapping:synthetic-inventory', version: '1', direction: 'read-only' },
          candidates: [{ sourceId: 'external:access', targetId: 'synthetic:application' }],
        } } } });
        const observed = await registry.route('decision', 'read', { id: 'observation:stewardship' }, context);
        expect(observed).toMatchObject({ ok: true, value: { node: { meta: {
          kind: 'observed-outcome', plan_id: process.env.GA_DEMO_PLAN!,
          plan_hash: process.env.GA_DEMO_HASH!, effect_operation: result.operationId,
          observed_type: 'historical-link-state',
        } } } });
      }
      const transition = await projectFinding(pool, after.finding, workingSet.sources);
      if (phase === 'seed') {
        expect(after.finding).toMatchObject(missing);
        expect(transition).toBe('new');
        const mapping = {
          id: 'mapping:synthetic-inventory', version: '1', purpose: 'Review customer access inventory',
          source: { system: 'synthetic-inventory', authority: 'synthetic-external-owner', identifierField: 'id' },
          target: { ledger: 'target', resourceType: 'application', authority: 'synthetic-owner' },
          direction: 'read-only', fields: [{ source: 'status', target: 'status', meaning: 'Availability reported by inventory', transformation: 'identity' }],
          freshness: { maximumAgeMs: 86400000 }, discrepancy: 'report',
        };
        const inventoryURL = process.env.GA_DEMO_INVENTORY_API!;
        const denied = await fetch(inventoryURL, { headers: { authorization: `Bearer ${process.env.GA_DEMO_TOKEN!}` } });
        expect(denied.status).toBe(403);
        let connectionPosition = 0;
        const review = await discoverInventory(mapping, [{ sourceId: 'external:access', targetId: 'synthetic:application' }], async () => {
          const reply = await fetch(inventoryURL, { headers: {
            authorization: `Bearer ${process.env.GA_DEMO_TOKEN!}`,
            'garden-connection': 'connection:synthetic-inventory',
            'garden-connection-purpose': 'customer-access-review',
          } });
          if (!reply.ok) throw new Error('Synthetic inventory unavailable');
          connectionPosition = Number(reply.headers.get('garden-connection-position'));
          if (!Number.isSafeInteger(connectionPosition) || connectionPosition <= 0) throw new Error('Connection provenance unavailable');
          return reply.json();
        });
        await writeFile(process.env.GA_DEMO_MAPPING_PLAN! + '.observation', JSON.stringify({
          source: review.mapping.source.system, sourceId: review.records[0]?.sourceId,
          mappingId: review.mapping.id, mappingVersion: review.mapping.version,
          observedAt: '2026-01-01T00:00:00Z', status: review.records[0]?.fields.status,
          connectionId: 'connection:synthetic-inventory', connectionPosition,
        }), { mode: 0o600 });
        expect(review.records).toEqual([{ sourceId: 'external:access', fields: { status: 'available' } }]);
        const firstObservation = {
          source: review.mapping.source.system, sourceId: review.records[0]?.sourceId,
          revision: 1, name: 'Customer Access', status: review.records[0]?.fields.status,
          observedAt: '2026-01-01T00:00:00Z',
        };
        expect(reconcileObservation(undefined, firstObservation)).toEqual({ state: 'accepted', observation: firstObservation });
        const contradictory = { ...firstObservation, status: 'offline', observedAt: '2026-01-01T06:00:00Z' };
        expect(reconcileObservation(firstObservation, contradictory)).toEqual({ state: 'conflict', observation: firstObservation, conflictingObservation: contradictory });
        const outdated = { ...firstObservation, revision: 0, observedAt: '2025-12-31T00:00:00Z' };
        // An out-of-order delivery keeps the newer retained observation unchanged.
        expect(reconcileObservation(contradictory, outdated)).toEqual({ state: 'older', observation: contradictory });
        const proposal = await planMappingActivation(registry, context, review, after.view.position);
        expect(proposal).toMatchObject({ ok: true, value: { asof_seq: after.view.position } });
        if (!proposal.ok) throw new Error('Mapping plan unavailable');
        await writeFile(process.env.GA_DEMO_MAPPING_PLAN!, JSON.stringify(proposal.value), { mode: 0o600 });
        expect((await inspect()).view.position).toBe(after.view.position);
        return;
      }
      expect(transition).toBe(phase === 'correct' ? 'resolved' : 'outstanding');
      expect(after.finding).toMatchObject({
        assessment: 'no-identified-incoherence', provenance: { sourcePosition: 4 },
        evidence: [{}, { reference: 'link:synthetic-stewardship' }],
      });
      expect(after.view.relationships).toContainEqual(expect.objectContaining({
        type: 'stewarded-by', to_node_id: 'synthetic:steward',
      }));
      const history = await inspect(3);
      expect(history.finding).toMatchObject(missing);
      if (before) expect(history.finding).toEqual(before.finding);
    } finally { await pool.end(); }
  });
});
