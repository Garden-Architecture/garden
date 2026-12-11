import unittest
from scripts.validate_product_tree import validate

BASE = '| GA-WI-01.1.01 — First | Work | Evidence | F1 |\n'
CURRENT = ('| GA-WI-01.1.01 — First | Work | Evidence | F1 | partial | — |\n'
           '| GA-WI-01.1.02 — Second | Work | Evidence | F1 | complete (retrospective) | GA-WI-01.1.01 |\n')


class ProductTreeValidationTest(unittest.TestCase):
    def test_valid_evolution(self):
        self.assertEqual([], validate(CURRENT, BASE))

    def test_missing_original_and_duplicate_are_rejected(self):
        errors = validate(CURRENT.replace('01.1.01', '01.1.02'), BASE)
        self.assertTrue(any('duplicate' in e for e in errors))
        self.assertTrue(any('baseline IDs missing' in e for e in errors))

    def test_invalid_status_and_broken_dependencies_are_rejected(self):
        errors = validate(CURRENT.replace('partial | —', 'done | GA-WI-99.9.99'), BASE)
        self.assertTrue(any('invalid or absent status' in e for e in errors))
        self.assertTrue(any('unknown dependency' in e for e in errors))

    def test_malformed_new_row_is_rejected(self):
        errors = validate(CURRENT + '| GA-WI-01.1.03 — Broken | F1 |\n', BASE)
        self.assertTrue(any('malformed Work Item' in e for e in errors))

    def test_f2_cannot_be_marked_complete(self):
        errors = validate(CURRENT.replace('F1 | partial', 'F2 | complete'), BASE)
        self.assertTrue(any('out-of-scope' in e for e in errors))


if __name__ == '__main__':
    unittest.main()
