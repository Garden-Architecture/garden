import { describe, expect, it } from 'vitest';
import { stewardSuggestion } from './model-proposal.js';

describe('scripted stewardship suggestion', () => {
  it('constructs a proposal without accepting authority or executable commands', () => {
    const input = { subject: 'work:one', steward: 'person:one', relationshipId: 'link:one' };
    expect(stewardSuggestion(input)).toEqual({ intents: [{ kind: 'CreateLink', payload: {
      link_id: 'link:one', from_node_id: 'work:one', to_node_id: 'person:one', type: 'stewarded-by',
    } }] });
    expect(() => stewardSuggestion({ ...input, approval: 'forged' })).toThrow();
    expect(() => stewardSuggestion({ ...input, steward: input.subject })).toThrow();
  });
});
