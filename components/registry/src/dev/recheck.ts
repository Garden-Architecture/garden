import { inspectContext } from './context.js';
inspectContext().then((result) => process.stdout.write(JSON.stringify(result) + '\n')).catch((error: unknown) => { process.stderr.write(`Development recheck failed: ${error instanceof Error ? error.message : 'unknown error'}\n`); process.exitCode = 1; });
