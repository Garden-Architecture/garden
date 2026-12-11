import { z } from 'zod';

const observationSchema = z.object({
  source: z.string().min(1),
  sourceId: z.string().min(1),
  revision: z.number().int().nonnegative().safe(),
  name: z.string().min(1),
  status: z.string().min(1),
  observedAt: z.string().datetime({ offset: true }),
}).strict();

export type ExternalObservation = z.infer<typeof observationSchema>;
export type ObservationReconciliation =
  | { state: 'accepted'; observation: ExternalObservation }
  | { state: 'duplicate'; observation: ExternalObservation }
  | { state: 'older'; observation: ExternalObservation }
  | { state: 'conflict'; observation: ExternalObservation; conflictingObservation: ExternalObservation };

// This compares observations from one source identity. It produces local
// reconciliation state and never writes to either source or Garden authority.
export function reconcileObservation(currentInput: unknown | undefined, incomingInput: unknown): ObservationReconciliation {
  const incoming = observationSchema.parse(incomingInput);
  if (currentInput === undefined) return { state: 'accepted', observation: incoming };
  const current = observationSchema.parse(currentInput);
  if (current.source !== incoming.source || current.sourceId !== incoming.sourceId) throw new Error('External observation identity mismatch');
  if (incoming.revision < current.revision) return { state: 'older', observation: current };
  if (incoming.revision > current.revision) return { state: 'accepted', observation: incoming };
  if (incoming.name !== current.name || incoming.status !== current.status) return { state: 'conflict', observation: current, conflictingObservation: incoming };
  return { state: 'duplicate', observation: current };
}
