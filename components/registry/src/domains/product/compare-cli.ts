import { compareProductSnapshots } from './compare-snapshots.js';
import { readSnapshotInput } from './read-snapshot-input.js';
async function main(): Promise<void> {
  const input: unknown = JSON.parse(await readSnapshotInput(process.stdin));
  if (!input || typeof input !== 'object' || !('intended' in input) || !('actual' in input)) throw new Error('Provide intended and actual snapshots');
  const pair = input as { intended: unknown; actual: unknown };
  const result = compareProductSnapshots(pair.intended, pair.actual);
  process.stdout.write(JSON.stringify(result) + '\n');
  if (!result.equivalent) process.exitCode = 2;
}
main().catch((error: unknown) => { process.stderr.write((error instanceof Error ? error.message : 'Comparison failed') + '\n'); process.exitCode = 1; });
