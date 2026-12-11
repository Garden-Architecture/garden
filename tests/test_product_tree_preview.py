import unittest
from scripts.preview_product_tree_import import preview

TREE = '''**Version:** 0.2
**Product ID:** `product:p`
**Product name:** P
**Description:** What it is
**Purpose:** Why it exists
# Product Tree
## Goal GA-G01 — Outcome
**Outcome:** Desired change
**Measures:** Existing evidence
### Job GA-J01.1 — Job
**Job To Be Done:** When needed, accomplish an outcome
| GA-WI-01.1.01 — First | Do first | Evidence | F1 | partial | — |
| GA-WI-01.1.02 — Second | Do second | Tests | F1 | planned | GA-WI-01.1.01 |
# Appendix A — end
'''


class PreviewTest(unittest.TestCase):
    def test_preserves_work_meaning_status_and_dependency(self):
        root = preview(TREE)['productTree']['product']
        self.assertEqual(root['metadata']['sourceText'], TREE)
        self.assertEqual(root['goals'][0]['metadata']['measures'], 'Existing evidence')
        items = root['goals'][0]['jobs'][0]['workItems']
        self.assertEqual(items[0]['metadata']['acceptanceEvidence'], 'Evidence')
        self.assertEqual(items[1]['relationships'], [{'type': 'depends-on', 'target': 'GA-WI-01.1.01'}])
        self.assertEqual(items[1]['metadata']['status'], 'planned')
        self.assertNotIn('snapshotAt', preview(TREE)['productTree'])

    def test_rejects_duplicate_id(self):
        with self.assertRaises(ValueError):
            preview(TREE.replace('GA-WI-01.1.02 — Second', 'GA-WI-01.1.01 — Second'))

    def test_rejects_unknown_dependency_and_missing_job_meaning(self):
        with self.assertRaises(ValueError):
            preview(TREE.replace('GA-WI-01.1.01 |\n# Appendix', 'GA-WI-99.9.99 |\n# Appendix'))
        with self.assertRaises(ValueError):
            preview(TREE.replace('**Job To Be Done:** When needed, accomplish an outcome', ''))

    def test_rejects_unmapped_tree_fields_and_duplicate_semantics(self):
        with self.assertRaisesRegex(ValueError, 'missing or duplicate Purpose'):
            preview(TREE.replace('**Purpose:** Why it exists', '**Purpose:** Why it exists\n**Purpose:** Different'))
        with self.assertRaisesRegex(ValueError, 'unhandled Product Tree content'):
            preview(TREE.replace('**Measures:** Existing evidence', '**Measures:** Existing evidence\n**Risk:** Lost if ignored'))
        with self.assertRaisesRegex(ValueError, 'duplicate Goal outcome'):
            preview(TREE.replace('**Outcome:** Desired change', '**Outcome:** Desired change\n**Outcome:** Different'))
        with self.assertRaisesRegex(ValueError, 'duplicate Job To Be Done'):
            preview(TREE.replace('**Job To Be Done:** When needed, accomplish an outcome',
                                 '**Job To Be Done:** When needed, accomplish an outcome\n**Job To Be Done:** Different'))


if __name__ == '__main__':
    unittest.main()
