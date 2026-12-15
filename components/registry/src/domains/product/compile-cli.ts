import { compileSnapshot } from './import-plan.js';
import { readSnapshotInput } from './read-snapshot-input.js';

// A local, non-authoritative compiler. It never contacts a Ledger or approves
// a plan; callers must protect snapshot input and resulting intent output.
async function main(): Promise<void> {
  const input = await readSnapshotInput(process.stdin);
  const tenant = process.env.GARDEN_TENANT;
  process.stdout.write(JSON.stringify(compileSnapshot(JSON.parse(input), tenant ? { productTenant: tenant } : undefined)) + '\n');
}
main().catch((error: unknown) => { process.stderr.write((error instanceof Error ? error.message : 'Snapshot compilation failed') + '\n'); process.exitCode = 1; });
