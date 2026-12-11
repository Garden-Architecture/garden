import copy
import unittest

from scripts.compare_product_snapshots import compare
from scripts.preview_product_tree_import import preview
from tests.test_product_tree_preview import TREE


class SnapshotComparisonTests(unittest.TestCase):
    def test_equal_and_transport_envelope(self):
        source = preview(TREE)
        target = copy.deepcopy(source)
        target['productTree']['product']['metadata']['gardenLedger'] = {'nodeMetadata': {'unverified': True}}
        result = compare(source, target)
        self.assertEqual(result['matching'], 5)
        self.assertEqual(result['different'], [])
        self.assertEqual(len(result['transportEnvelope']['missingOnSource']), 5)
        self.assertEqual(len(result['transportEnvelope']['missingOnTarget']), 4)
        self.assertIn('transport envelope', result['limitations'][1])

    def test_transport_comparison_does_not_assume_authenticity(self):
        source = preview(TREE)
        source['productTree']['product']['metadata']['gardenLedger'] = {'provenance': 'claimed'}
        target = copy.deepcopy(source)
        result = compare(source, target)
        self.assertEqual(result['transportEnvelope']['matching'], 1)
        target['productTree']['product']['metadata']['gardenLedger']['provenance'] = 'changed'
        result = compare(source, target)
        self.assertEqual(result['transportEnvelope']['different'], [source['productTree']['product']['id']])
        self.assertIn('does not establish authentic', result['limitations'][1])

    def test_changed_and_absent_information(self):
        source = preview(TREE)
        target = copy.deepcopy(source)
        items = target['productTree']['product']['goals'][0]['jobs'][0]['workItems']
        changed = items[0]['id']
        items[0]['metadata']['acceptanceEvidence'] = 'changed'
        missing = items.pop()['id']
        result = compare(source, target)
        self.assertEqual(result['different'], [{'id': changed, 'fields': ['metadata']}])
        self.assertEqual(result['onlyInSourceSnapshot'], [missing])
        self.assertIn('does not establish Ledger-wide', result['limitations'][0])

    def test_duplicate_and_invalid_hierarchy_are_rejected(self):
        source = preview(TREE)
        target = copy.deepcopy(source)
        items = target['productTree']['product']['goals'][0]['jobs'][0]['workItems']
        items.append(copy.deepcopy(items[0]))
        with self.assertRaisesRegex(ValueError, 'duplicate identity'):
            compare(source, target)
        target = copy.deepcopy(source)
        target['productTree']['product']['goals'][0]['workItems'] = []
        with self.assertRaisesRegex(ValueError, 'hierarchy'):
            compare(source, target)

    def test_unknown_attributes_and_relationships_are_not_discarded(self):
        source = preview(TREE)
        target = copy.deepcopy(source)
        item = target['productTree']['product']['goals'][0]['jobs'][0]['workItems'][0]
        item['metadata']['futureAttribute'] = {'meaning': 'retained'}
        item['relationships'] = [{'type': 'supersedes', 'target': 'work:other'}]
        result = compare(source, target)
        self.assertEqual(result['different'], [{'id': item['id'], 'fields': ['metadata', 'relationships']}])

    def test_parent_changes_are_reported(self):
        source = preview(TREE)
        target = copy.deepcopy(source)
        goal = target['productTree']['product']['goals'][0]
        second = copy.deepcopy(goal['jobs'][0])
        second['id'] = 'job:second'
        second['workItems'] = [goal['jobs'][0]['workItems'].pop()]
        goal['jobs'].append(second)
        result = compare(source, target)
        self.assertEqual(result['different'], [{'id': second['workItems'][0]['id'], 'fields': ['$parent']}])
        self.assertEqual(result['onlyInTargetSnapshot'], ['job:second'])


if __name__ == '__main__':
    unittest.main()
