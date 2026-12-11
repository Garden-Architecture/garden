import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { productResourceSchemas } from './manifest.js';
import { productTreeSnapshotSchema } from './snapshot.js';

const fixtures = JSON.parse(readFileSync(new URL('../../../../../contracts/product-mutation-v1-fixtures.json', import.meta.url), 'utf8')) as Array<{ name: string; kind: keyof typeof productResourceSchemas; data: unknown; valid: boolean }>;
describe('shared Product mutation contract', () => {
  for (const fixture of fixtures) it(fixture.name, () => {
    expect(productResourceSchemas[fixture.kind].safeParse(fixture.data).success).toBe(fixture.valid);
  });
  it('retains meaningful source whitespace instead of silently changing it', () => {
    const input = { productTree: { standardVersion: '0.1', product: { id: 'p', type: 'Product', name: ' P ', description: ' D ', purpose: ' P ' } } };
    expect(productTreeSnapshotSchema.parse(input).productTree.product).toMatchObject({ name: ' P ', description: ' D ', purpose: ' P ' });
    expect(productResourceSchemas.product.parse({ description: ' D ', purpose: ' P ' })).toEqual({ description: ' D ', purpose: ' P ' });
  });
});
