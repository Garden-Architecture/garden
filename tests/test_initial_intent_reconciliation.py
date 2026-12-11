import copy
import json
from pathlib import Path
import subprocess
import unittest

from scripts.preview_product_tree_import import preview
from scripts.reconcile_initial_intents import reconcile
from tests.test_product_tree_preview import TREE

ROOT = Path(__file__).resolve().parents[1]


class InitialIntentReconciliationTests(unittest.TestCase):
    def test_reconciles_synthetic_compiled_tree_and_rejects_loss(self):
        snapshot = preview(TREE)
        result = subprocess.run(['node', str(ROOT/'components/registry/dist/domains/product/compile-cli.js')], input=json.dumps(snapshot), text=True, capture_output=True, check=True)
        intents = json.loads(result.stdout)
        report = reconcile(snapshot, intents)
        self.assertEqual(report['counts'], {'Product': 1, 'Goal': 1, 'Job': 1, 'WorkItem': 2})
        changed = copy.deepcopy(intents)
        node = next(x for x in changed if x['kind'] == 'CreateNode' and x['payload']['meta']['resource_type'] == 'work-item')
        node['payload']['meta']['data']['snapshotMetadata']['acceptanceEvidence'] = 'lost'
        with self.assertRaisesRegex(ValueError, 'Node field mismatch'): reconcile(snapshot, changed)
        with self.assertRaisesRegex(ValueError, 'relationship mismatch'): reconcile(snapshot, intents[:-1])
        duplicate = copy.deepcopy(intents); duplicate.append(copy.deepcopy(intents[0]))
        with self.assertRaisesRegex(ValueError, 'duplicate'): reconcile(snapshot, duplicate)
        unsupported = copy.deepcopy(snapshot)
        unsupported['productTree']['product']['unknownField'] = 'unmapped'
        with self.assertRaisesRegex(ValueError, 'unsupported source field'): reconcile(unsupported, intents)

    def test_refuses_unsupported_material_mapping(self):
        snapshot = preview(TREE)
        snapshot['productTree']['product']['materials'] = [{'title': 'Evidence', 'url': 'https://example.invalid/evidence'}]
        with self.assertRaisesRegex(ValueError, 'Material mapping'): reconcile(snapshot, [])

if __name__ == '__main__': unittest.main()
