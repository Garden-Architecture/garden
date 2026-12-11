import { writeFile } from 'node:fs/promises';
import { describe, it } from 'vitest';
import { compileSnapshot } from './import-plan.js';

// A disposable synthetic fixture supplied to the Go/PostgreSQL integration
// harness. No live or owner Product Tree is read or written here.
describe.skipIf(!process.env.GA_IMPORT_FIXTURE_PATH)('compiled Product import fixture', () => {
  it('emits a synthetic intent list for the governed service test', async () => {
    const intents = compileSnapshot({ productTree: { standardVersion: '0.1', product: { id: 'product:import-fixture', type: 'Product', name: 'Synthetic product', description: 'A synthetic fixture', purpose: 'Exercise governed lifecycle', goals: [{ id: 'goal:import-fixture', type: 'Goal', name: 'Goal', outcome: 'A useful outcome', jobs: [{ id: 'job:import-fixture', type: 'Job', name: 'Job', jobToBeDone: 'When needed, complete a task', workItems: [{ id: 'work:import-fixture', type: 'WorkItem', name: 'Existing work', description: 'A bounded change', metadata: { status: 'planned', acceptanceEvidence: 'Verified change' }, materials: [{ title: 'Imported evidence', url: 'https://example.invalid/imported' }] }] }] }] } } });
    await writeFile(process.env.GA_IMPORT_FIXTURE_PATH!, JSON.stringify(intents));
  });
});
