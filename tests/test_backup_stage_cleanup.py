import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = (ROOT / 'scripts/garden-service-local.sh').read_text()
STAT_UID = 'stat_uid() {\n' + SCRIPT.split('stat_uid() {\n', 1)[1].split('\n}\n', 1)[0] + '\n}\n'
FUNCTION = STAT_UID + SCRIPT.split('# BEGIN BACKUP STAGE CLEANUP\n', 1)[1].split('# END BACKUP STAGE CLEANUP', 1)[0]


def write_fake_stat(directory, flavor):
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / 'stat'
    uid = str(os.getuid())
    if flavor == 'gnu':
        path.write_text(f'''#!/bin/sh
case "$1" in
 --version) echo 'stat (GNU coreutils) fixture'; exit 0;;
 -c) [ "$2" = '%u' ] || exit 1; printf '%s\\n' '{uid}' ;;
 *) echo 'unexpected GNU stat invocation' >&2; exit 1;;
esac
''')
    else:
        path.write_text(f'''#!/bin/sh
case "$1" in
 --version) exit 1;;
 -f) [ "$2" = '%u' ] || exit 1; printf '%s\\n' '{uid}' ;;
 *) echo 'unexpected BSD stat invocation' >&2; exit 1;;
esac
''')
    path.chmod(0o755)


class BackupStageCleanupTests(unittest.TestCase):
    def test_only_exact_marked_owned_stage_is_removed(self):
        # Retain this private test root; the function removes only the one
        # invocation-specific stage whose identity it independently verifies.
        root = Path(tempfile.mkdtemp(prefix='garden-backup-stage-test-')).resolve()
        (root / '.test-session').write_text('backup-stage-regression\n')
        marker = 'a' * 24
        stage = root / ('backup-stage-' + marker)
        stage.mkdir()
        (stage / '.session-marker').write_text(marker + '\n')
        (stage / 'archive.tar').write_text('synthetic')
        unrelated = root / 'unrelated'
        unrelated.write_text('preserve')
        def cleanup(path, token=marker):
            return subprocess.run(['sh', '-c', FUNCTION + '\ncleanup_backup_stage "$1" "$2" "$3"', 'sh', str(root), str(path), token], capture_output=True)
        self.assertNotEqual(cleanup(stage, 'b' * 24).returncode, 0)
        (stage / '.session-marker').write_text('wrong\n')
        self.assertNotEqual(cleanup(stage).returncode, 0)
        self.assertTrue((stage / 'archive.tar').exists())
        (stage / '.session-marker').unlink()
        (stage / '.session-marker').symlink_to(unrelated)
        self.assertNotEqual(cleanup(stage).returncode, 0)
        (stage / '.session-marker').unlink()
        (stage / '.session-marker').write_text(marker + '\n')
        self.assertEqual(cleanup(stage).returncode, 0)
        self.assertFalse(stage.exists())
        self.assertEqual(unrelated.read_text(), 'preserve')
        other = root / ('backup-stage-' + 'b' * 24)
        other.symlink_to(root, target_is_directory=True)
        self.assertNotEqual(cleanup(other, 'b' * 24).returncode, 0)
        self.assertTrue(unrelated.exists())

    def test_cleanup_selects_gnu_and_bsd_stat_syntax(self):
        for flavor in ('gnu', 'bsd'):
            with self.subTest(flavor=flavor):
                root = Path(tempfile.mkdtemp(prefix='garden-backup-stat-test-')).resolve()
                (root / '.test-session').write_text('backup-stat-regression\n')
                marker = 'a' * 24
                stage = root / ('backup-stage-' + marker)
                stage.mkdir()
                (stage / '.session-marker').write_text(marker + '\n')
                fake = root / 'fake'
                write_fake_stat(fake, flavor)
                env = dict(os.environ, PATH=str(fake) + os.pathsep + os.environ['PATH'])
                def cleanup(path, token=marker):
                    return subprocess.run(['sh', '-c', FUNCTION + '\ncleanup_backup_stage "$1" "$2" "$3"', 'sh', str(root), str(path), token], env=env, capture_output=True)
                self.assertNotEqual(cleanup(stage, 'b' * 24).returncode, 0)
                self.assertTrue(stage.exists())
                self.assertEqual(cleanup(stage).returncode, 0)
                self.assertFalse(stage.exists())


if __name__ == '__main__':
    unittest.main()

class BackupStagingFlowTests(unittest.TestCase):
    def run_backup_flow(self, stat_flavor):
        root = Path(tempfile.mkdtemp(prefix='garden-backup-flow-test-')).resolve()
        (root / '.test-session').write_text('backup-flow-regression\n')
        state = root / 'state'; state.mkdir()
        bundle = root / 'bundle'; (bundle / 'bin').mkdir(parents=True)
        (state / 'bin').mkdir(); (state / 'migrations').mkdir(); (state / 'evidence').mkdir()
        tls = root / 'tls'; tls.mkdir()
        for name in ('migrated', 'recovery.crt', 'recovery-fingerprint', 'database', 'owner-public',
                     'password-foundation', 'password-product', 'password-reader', 'password-admin',
                     'password-decision', 'active-revision'):
            (state / name).write_text(('abc123' if name == 'database' else 'fixture') + '\n')
        for name in ('service.crt', 'service.key'):
            (tls / name).write_text('fixture\n')
        (state / 'migrations' / '001.sql').write_text('fixture\n')
        (state / 'evidence' / 'fixture').write_text('synthetic evidence\n')
        audit = state / 'bin' / 'garden-runtime-audit'; audit.write_text('#!/bin/sh\nexit 0\n'); audit.chmod(0o755)
        state_backup = state / 'bin' / 'garden-backup'; state_backup.write_text('#!/bin/sh\nexit 0\n'); state_backup.chmod(0o755)
        backup = bundle / 'bin' / 'garden-backup'
        backup.write_text('''#!/bin/sh
if [ "$1" = seal ]; then
 tar -tf "$2" > "$TEST_ROOT/archive-list"
 printf '%s\\n' sealed > "$TEST_ROOT/sealed"
fi
'''); backup.chmod(0o755)
        branch = SCRIPT.split(' backup)\n', 1)[1].split('\n share-backup)', 1)[0]
        branch = branch.rsplit(';;', 1)[0]
        harness = FUNCTION + r'''
verify_bundle() { :; }
colima() { :; }
docker_local() {
 case "$1 $2" in
  'inspect --format') case "$3" in *Running*) echo true;; *) echo "$profile";; esac;;
  'port '*) echo 127.0.0.1:43210;;
  'exec '*) case "$3" in psql) case "$*" in *pg_stat_activity*|*pg_namespace*) echo 0;; *max\(seq\)*) echo 1;; *) :;; esac;; pg_dump) echo synthetic-dump;; esac;;
 esac
}
''' + branch
        env = dict(os.environ, TEST_ROOT=str(root), state=str(state), bundle=str(bundle), tls_dir=str(tls),
                   profile='fixture', label='fixture.label', db_name='garden_local_synthetic', foundation_profile='synthetic',
                   PATH=str(root / 'fake') + os.pathsep + os.environ['PATH'])
        write_fake_stat(root / 'fake', stat_flavor)
        result = subprocess.run(['sh', '-c', harness], env=env, capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((root / 'sealed').read_text().strip(), 'sealed')
        archive = (root / 'archive-list').read_text()
        self.assertIn('./ledger.dump', archive)
        self.assertIn('./evidence/fixture', archive)
        self.assertNotIn('.session-marker', archive)
        self.assertEqual(list(state.glob('backup-stage-*')), [])
        self.assertFalse((state / 'backup-pending.tar').exists())

    def test_sealed_archive_has_payload_and_unique_stage_is_removed(self):
        for flavor in ('gnu', 'bsd'):
            with self.subTest(flavor=flavor):
                self.run_backup_flow(flavor)
