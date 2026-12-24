// Navigation and detail must agree on the recorded status. Imported snapshots
// can retain status in portable metadata; a current direct value takes priority.
export function navigationStatus(kind: unknown, data: unknown): string | undefined {
  if (kind !== 'work-item' || !data || typeof data !== 'object' || Array.isArray(data)) return undefined;
  const record = data as Record<string, unknown>;
  if (typeof record.status === 'string' && record.status.trim()) return record.status;
  const metadata = record.snapshotMetadata;
  if (!metadata || typeof metadata !== 'object' || Array.isArray(metadata)) return undefined;
  const status = (metadata as Record<string, unknown>).status;
  return typeof status === 'string' && status.trim() ? status : undefined;
}
