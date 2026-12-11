"""Synthetic end-to-end continuity; requires the external age tools."""
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / 'scripts' / 'development-continuity.py'


@unittest.skipUnless(shutil.which('age') and shutil.which('age-keygen'), 'age tools not installed')
class ContinuityTests(unittest.TestCase):
    def test_synthetic_history_worktree_context_and_safe_restore(self):
        with tempfile.TemporaryDirectory(prefix='garden-development-continuity-test-') as t:
            root = Path(t)
            repo = root / 'repo'
            repo.mkdir()

            def git(*args):
                return subprocess.run(['git', '-C', str(repo), *args], check=True, capture_output=True, text=True).stdout.strip()

            git('init', '-b', 'main')
            git('config', 'user.name', 'Synthetic')
            git('config', 'user.email', 'synthetic@example.invalid')
            (repo / '.gitignore').write_text('context/\n')
            (repo / 'tracked.txt').write_text('committed')
            (repo / 'deleted.txt').write_text('delete in worktree')
            (repo / 'executable.sh').write_text('#!/bin/sh\nexit 0\n')
            (repo / 'executable.sh').chmod(0o755)
            git('add', '.')
            git('commit', '-m', 'synthetic')
            git('branch', 'other')
            git('tag', 'synthetic-tag')
            (repo / 'second.txt').write_text('second commit')
            git('add', 'second.txt')
            git('commit', '-m', 'second')
            head = git('rev-parse', 'HEAD')
            by_ref_name = lambda lines: sorted(lines, key=lambda line: line.split(' ', 1)[1])
            expected_refs = by_ref_name(git('show-ref').splitlines())
            (repo / 'tracked.txt').write_text('uncommitted')
            (repo / 'untracked.txt').write_text('new')
            (repo / 'deleted.txt').unlink()
            (repo / 'context').mkdir()
            (repo / 'context' / 'tree.md').write_text('synthetic private tree')
            duplicate_context = root / 'duplicate' / 'context'
            duplicate_context.mkdir(parents=True)
            (duplicate_context / 'other.md').write_text('different tree')

            key = root / 'key'
            subprocess.run(['age-keygen', '-o', str(key)], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            recipient = subprocess.check_output(['age-keygen', '-y', str(key)], text=True).strip()
            archive = root / 'snapshot.age'
            destination = root / 'restored'

            def run(*args):
                return subprocess.run(['python3', str(SCRIPT), *map(str, args)], capture_output=True, text=True)

            result = run('create', '--repo', repo, '--recipient', recipient, '--output', archive, '--include', repo / 'context')
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertNotIn(b'synthetic private tree', archive.read_bytes())
            self.assertNotEqual(run('create', '--repo', repo, '--recipient', recipient, '--output', root / 'duplicate.age', '--include', repo / 'context', '--include', duplicate_context).returncode, 0)

            result = run('inspect', '--archive', archive, '--identity', key, '--full')
            self.assertEqual(result.returncode, 0, result.stderr)
            inventory = json.loads(result.stdout)
            self.assertEqual(head, inventory['head'])
            self.assertEqual('main', inventory['branch'])
            self.assertEqual(expected_refs, inventory['refs'])
            self.assertEqual(len(expected_refs), inventory['ref_count'])
            self.assertIn('worktree/tracked.txt', {item['name'] for item in inventory['inventory']})
            self.assertIn('included/context/tree.md', {item['name'] for item in inventory['inventory']})
            self.assertEqual(['deleted.txt'], inventory['deleted_worktree'])

            result = run('restore', '--archive', archive, '--identity', key, '--destination', destination)
            self.assertEqual(result.returncode, 0, result.stderr)
            restored = destination / 'repository'
            self.assertEqual((restored / 'tracked.txt').read_text(), 'uncommitted')
            self.assertEqual((restored / 'untracked.txt').read_text(), 'new')
            self.assertEqual((restored / 'second.txt').read_text(), 'second commit')
            self.assertFalse((restored / 'deleted.txt').exists())
            self.assertNotEqual((restored / 'executable.sh').stat().st_mode & 0o111, 0)
            self.assertEqual((destination / 'included' / 'context' / 'tree.md').read_text(), 'synthetic private tree')
            self.assertEqual(subprocess.check_output(['git', '-C', str(restored), 'rev-parse', 'HEAD'], text=True).strip(), head)
            bundle_refs = by_ref_name(line for line in subprocess.check_output(['git', 'bundle', 'list-heads', str(destination / 'history.bundle')], text=True).splitlines() if not line.endswith(' HEAD'))
            self.assertEqual(expected_refs, bundle_refs)
            clone = root / 'clone'
            subprocess.run(['git', 'clone', str(destination / 'history.bundle'), str(clone)], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            self.assertEqual((clone / 'tracked.txt').read_text(), 'committed')
            self.assertTrue((clone / 'deleted.txt').exists())

            self.assertNotEqual(run('restore', '--archive', archive, '--identity', key, '--destination', destination).returncode, 0)
            self.assertNotEqual(run('create', '--repo', repo, '--recipient', recipient, '--output', archive).returncode, 0)
            self.assertNotEqual(run('create', '--repo', repo, '--recipient', recipient, '--output', repo / 'inside.age').returncode, 0)

            tampered = root / 'tampered.age'
            data = bytearray(archive.read_bytes())
            data[len(data) // 2] ^= 1
            tampered.write_bytes(data)
            self.assertNotEqual(run('restore', '--archive', tampered, '--identity', key, '--destination', root / 'tampered-restore').returncode, 0)

            self.assertEqual((repo / 'tracked.txt').read_text(), 'uncommitted')
            self.assertEqual((repo / 'untracked.txt').read_text(), 'new')
            self.assertFalse((repo / 'deleted.txt').exists())
            self.assertFalse((repo / 'inside.age').exists())

            # An explicit owner-selected unencrypted development copy uses the
            # same inventory, integrity and non-overwrite checks.
            plain = root / 'snapshot.tar'
            plain_destination = root / 'plain-restored'
            result = run('create', '--repo', repo, '--plaintext', '--output', plain, '--include', repo / 'context')
            self.assertEqual(result.returncode, 0, result.stderr)
            result = run('inspect', '--archive', plain, '--plaintext', '--full')
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(json.loads(result.stdout)['head'], head)
            result = run('restore', '--archive', plain, '--plaintext', '--destination', plain_destination, '--attach-context')
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual((plain_destination / 'repository' / 'tracked.txt').read_text(), 'uncommitted')
            self.assertEqual((plain_destination / 'included' / 'context' / 'tree.md').read_text(), 'synthetic private tree')
            self.assertEqual((plain_destination / 'repository' / 'context' / 'tree.md').read_text(), 'synthetic private tree')
            self.assertNotIn('context', subprocess.check_output(['git', '-C', str(plain_destination / 'repository'), 'status', '--short'], text=True))
            self.assertNotEqual(run('restore', '--archive', plain, '--plaintext', '--destination', plain_destination).returncode, 0)
            damaged = root / 'damaged.tar'
            data = plain.read_bytes()
            self.assertIn(b'synthetic private tree', data)
            damaged.write_bytes(data.replace(b'synthetic private tree', b'synthetic altered tree', 1))
            self.assertNotEqual(run('restore', '--archive', damaged, '--plaintext', '--destination', root / 'damaged-restore').returncode, 0)


if __name__ == '__main__':
    unittest.main()
