import { z } from 'zod';

const scriptedSuggestion = z.object({
  subject: z.string().min(1).max(256),
  steward: z.string().min(1).max(256),
  relationshipId: z.string().min(1).max(256),
}).strict();

// Inference supplies a candidate only. Planning, exact approval and execution
// remain separate governed operations with their normal authority checks.
export function stewardSuggestion(input: unknown) {
  const suggestion = scriptedSuggestion.parse(input);
  if (suggestion.subject === suggestion.steward) throw new Error('Steward must differ from subject');
  return {
    intents: [{
      kind: 'CreateLink',
      payload: {
        link_id: suggestion.relationshipId,
        from_node_id: suggestion.subject,
        to_node_id: suggestion.steward,
        type: 'stewarded-by',
      },
    }],
  };
}
