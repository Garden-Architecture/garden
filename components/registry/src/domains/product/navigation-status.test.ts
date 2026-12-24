import { describe, expect, it } from 'vitest';
import { navigationStatus } from './navigation-status.js';

describe('Product navigation status', () => {
  it('uses current status before imported source metadata', () => {
    expect(navigationStatus('work-item', { status: 'partial', snapshotMetadata: { status: 'completed' } })).toBe('partial');
  });
  it('retains a source status when there is no direct status', () => {
    expect(navigationStatus('work-item', { snapshotMetadata: { status: 'proposed' } })).toBe('proposed');
  });
  it('does not invent statuses for other nodes or invalid metadata', () => {
    expect(navigationStatus('job', { status: 'completed' })).toBeUndefined();
    expect(navigationStatus('work-item', { snapshotMetadata: { status: 3 } })).toBeUndefined();
    expect(navigationStatus('work-item', null)).toBeUndefined();
  });
});
