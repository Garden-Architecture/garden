import { describe, expect, it } from 'vitest';
import { landscapeMappingSchema, reviewMappingCandidates } from './mapping.js';

describe('Landscape Mapping review', () => {
  const mapping = {
    id: 'mapping:inventory', version: '1', purpose: 'Review application status',
    source: { system: 'synthetic-inventory', authority: 'external-owner', identifierField: 'id' },
    target: { ledger: 'work', resourceType: 'application', authority: 'garden-steward' },
    direction: 'read-only', fields: [{ source: 'status', target: 'status', meaning: 'Reported availability', transformation: 'identity' }],
    freshness: { maximumAgeMs: 86400000 }, discrepancy: 'report',
  };
  it('requires explicit read-only semantics and rejects duplicate field correspondences', () => {
    expect(landscapeMappingSchema.parse(mapping).source.authority).toBe('external-owner');
    expect(landscapeMappingSchema.safeParse({ ...mapping, direction: 'write' }).success).toBe(false);
    expect(landscapeMappingSchema.safeParse({ ...mapping, fields: [...mapping.fields, mapping.fields[0]] }).success).toBe(false);
  });
  it('keeps ambiguous identities visible for review', () => {
    expect(reviewMappingCandidates([
      { sourceId: 'source:a', targetId: 'application:a' },
      { sourceId: 'source:a', targetId: 'application:b' },
      { sourceId: 'source:c', targetId: 'application:c' },
    ])).toEqual([
      { sourceId: 'source:a', targetId: 'application:a', status: 'ambiguous' },
      { sourceId: 'source:a', targetId: 'application:b', status: 'ambiguous' },
      { sourceId: 'source:c', targetId: 'application:c', status: 'review-required' },
    ]);
  });
});
