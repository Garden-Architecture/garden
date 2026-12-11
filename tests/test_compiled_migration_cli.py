import json
import subprocess
import unittest
from pathlib import Path

from scripts.preview_product_tree_import import preview
from tests.test_product_tree_preview import TREE

ROOT = Path(__file__).resolve().parent.parent


class CompiledMigrationCLITests(unittest.TestCase):
    def test_synthetic_snapshot_compiles_without_a_ledger(self):
        command = ['node', str(ROOT / 'components/registry/dist/domains/product/compile-cli.js')]
        result = subprocess.run(command, input=json.dumps(preview(TREE)), text=True, capture_output=True, cwd=ROOT, check=True)
        intents = json.loads(result.stdout)
        self.assertTrue(any(i['kind'] == 'CreateNode' for i in intents))
        self.assertTrue(any(i['kind'] == 'CreateLink' for i in intents))
        invalid = subprocess.run(command, input='{}', text=True, capture_output=True, cwd=ROOT)
        self.assertNotEqual(invalid.returncode, 0)
        self.assertEqual(invalid.stdout, '')


if __name__ == '__main__':
    unittest.main()
