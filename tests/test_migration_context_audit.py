import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from scripts.audit_migration_context import audit_narrative_sections, audit_tree, inventory
from scripts.preview_product_tree_import import preview
from tests.test_product_tree_preview import TREE


class MigrationContextAuditTests(unittest.TestCase):
    def test_narrative_inventory_distinguishes_appendices_from_tree_nodes(self):
        source = 'Preamble\n# Product Tree\nA tree\n# Appendix A — Guidance\nFirst\n# Appendix B — Evidence\nSecond\n'
        sections = audit_narrative_sections(source)
        self.assertEqual([s['title'] for s in sections], ['Preamble', 'Appendix A — Guidance', 'Appendix B — Evidence'])
        self.assertTrue(all(s['disposition'] == 'retained-in-source-text-not-yet-accessible-material' for s in sections))
        changed = audit_narrative_sections(source.replace('First', 'Changed'))
        self.assertNotEqual(sections[1]['sha256'], changed[1]['sha256'])
        self.assertEqual(sections[2]['sha256'], changed[2]['sha256'])
        with self.assertRaisesRegex(ValueError, 'boundary'):
            audit_narrative_sections('No tree')

    def test_checks_each_work_item_field_and_dependencies(self):
        report = audit_tree(TREE)
        self.assertEqual((report['goals'], report['jobs'], report['workItems'], report['dependencies']), (1, 1, 2, 1))
        self.assertEqual(report['workItemFields'][1]['dependencyCount'], 1)
        altered = preview(TREE)
        altered['productTree']['product']['goals'][0]['jobs'][0]['workItems'][0]['metadata']['acceptanceEvidence'] = 'lost obligation'
        with patch('scripts.audit_migration_context.preview', return_value=altered):
            with self.assertRaisesRegex(ValueError, 'field mismatch'):
                audit_tree(TREE)
        altered = preview(TREE)
        altered['productTree']['product']['goals'][0]['outcome'] = 'changed meaning'
        with patch('scripts.audit_migration_context.preview', return_value=altered):
            with self.assertRaisesRegex(ValueError, 'Goal outcome mismatch'):
                audit_tree(TREE)
        altered = preview(TREE)
        altered['productTree']['product']['goals'][0]['jobs'][0]['jobToBeDone'] = 'changed meaning'
        with patch('scripts.audit_migration_context.preview', return_value=altered):
            with self.assertRaisesRegex(ValueError, 'Job meaning mismatch'):
                audit_tree(TREE)

    def test_inventory_does_not_follow_symlinks_or_claim_materials(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp); (root / 'context' / 'evidence').mkdir(parents=True)
            (root / 'AGENTS.md').write_text('instructions')
            (root / 'context' / 'snapshot.md').write_text('synthetic')
            records = inventory(root)
            self.assertEqual(len(records), 2)
            self.assertTrue(all(record['targetLocator'] is None for record in records))
            (root / 'context' / 'link.md').symlink_to(root / 'AGENTS.md')
            with self.assertRaisesRegex(ValueError, 'symlinked'):
                inventory(root)

    def test_generated_audits_do_not_inventory_each_other(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            evidence = root / 'context' / 'evidence'
            evidence.mkdir(parents=True)
            (root / 'AGENTS.md').write_text('instructions')
            (evidence / 'migration-context-audit.json').write_text('old audit')
            (evidence / 'migration-audit-latest.json').write_text('new audit')
            (evidence / 'receipt.json').write_text('retained evidence')
            self.assertEqual([r['path'] for r in inventory(root)], ['AGENTS.md', 'context/evidence/receipt.json'])

if __name__ == '__main__':
    unittest.main()
