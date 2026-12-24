import { execFile } from 'node:child_process';
import { isAbsolute } from 'node:path';
import { promisify } from 'node:util';

const execute = promisify(execFile);

// The participant holds the signing key. Each call produces a bounded proof;
// neither this client nor possession of the key creates Ledger authority.
export type ScopedObservationTarget = 'product' | 'organisation' | 'decision';

export function credentialProvider(env: NodeJS.ProcessEnv, base = '', target?: ScopedObservationTarget): () => Promise<string> {
  const token = env.GARDEN_PARTICIPANT_TOKEN;
  const executable = env.GARDEN_PARTICIPANT_PROOF_COMMAND;
  const key = env.GARDEN_PARTICIPANT_KEY;
  const binding = env.GARDEN_PARTICIPANT_BINDING;
  if (target !== undefined && target !== 'product' && target !== 'organisation' && target !== 'decision') throw new Error('Unsupported participant proof target');
  if (target !== undefined && (token || !executable || !key || !binding || !base || !isAbsolute(executable) || !isAbsolute(key) || !isAbsolute(binding))) throw new Error('Scoped participant key credential required');
  if (token && !executable && !key && !binding) return async () => token;
  if (token || !executable || !key || !binding || !base || !isAbsolute(executable) || !isAbsolute(key) || !isAbsolute(binding)) throw new Error('Configure one participant credential method');
  const origin = new URL(base).origin;
  return async () => {
    const response = await fetch(`${origin}/v1/auth/participant-challenge`, { redirect: 'error', signal: AbortSignal.timeout(5000) });
    if (!response.ok) throw new Error('Participant challenge unavailable');
    const body: unknown = await response.json();
    if (typeof body !== 'object' || body === null || !('challenge' in body) || typeof body.challenge !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(body.challenge)) throw new Error('Participant challenge unavailable');
    const { stdout } = await execute(executable, target === undefined ? ['proof', key, binding, body.challenge] : ['proof', key, binding, body.challenge, target], { timeout: 5000, maxBuffer: 16384 });
    const proof = stdout.trim();
    if (!/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(proof) || proof.length > 8192) throw new Error('Participant proof unavailable');
    return proof;
  };
}
