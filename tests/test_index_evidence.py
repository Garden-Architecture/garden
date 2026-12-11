import importlib.util
import unittest
from pathlib import Path

spec = importlib.util.spec_from_file_location('index_evidence', Path(__file__).resolve().parents[1] / 'scripts/index_evidence.py')
index = importlib.util.module_from_spec(spec)
spec.loader.exec_module(index)

class IndexTests(unittest.TestCase):
    def test_extracts_work_items_and_rejects_duplicates(self):
        row = '| GA-WI-01.1.01 — Pin sources | Work | Evidence | F0 |'
        self.assertEqual(index.work_items(row)[0]['id'], 'GA-WI-01.1.01')
        with self.assertRaises(ValueError):
            index.work_items(row + '\n' + row)

    def test_normative_candidates_keep_source_location(self):
        rows = index.candidates('# Standard\n## Identity\nA node MUST have identity.\nOther text.', 'standard')
        self.assertEqual([(r['id'], r['section'], r['status']) for r in rows], [('standard:L3', 'Identity', 'unreviewed')])

if __name__ == '__main__':
    unittest.main()
