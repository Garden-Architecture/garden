import os
import hashlib
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]


class ServiceInstallerTests(unittest.TestCase):
    def test_initialize_does_not_overwrite_existing_state(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            home = root / 'home'
            home.mkdir()
            bundle = root / 'bundle'
            (bundle / 'bin').mkdir(parents=True)
            (bundle / 'migrations').mkdir()
            (bundle / 'runtime' / 'bin').mkdir(parents=True)
            (bundle / 'runtime' / 'share' / 'lima').mkdir(parents=True)
            (bundle / 'client').mkdir()
            (bundle / 'migration-tools').mkdir()
            (bundle / 'client' / 'fixture').write_text('client fixture\n')
            (bundle / 'migration-tools' / 'fixture').write_text('migration fixture\n')
            script = bundle / 'garden-service-local.sh'
            shutil.copy(ROOT / 'scripts/garden-service-local.sh', script)
            shutil.copy(ROOT / 'scripts/garden-synthetic-restore.sh', bundle / 'garden-synthetic-restore.sh')
            shutil.copy(ROOT / 'scripts/garden-synthetic-recovered-service.sh', bundle / 'garden-synthetic-recovered-service.sh')
            for name in ('garden-owner-key', 'garden-foundation', 'garden-ledger', 'garden-backup', 'garden-recovery-extract', 'garden-recovery-check', 'garden-service-tls', 'garden-runtime-audit'):
                path = bundle / 'bin' / name
                path.write_text('#!/bin/sh\nexit 0\n')
                path.chmod(0o755)
            (bundle / 'migrations' / '001.sql').write_text('-- synthetic fixture\n')
            for name in ('colima', 'docker', 'limactl', 'lima'):
                path = bundle / 'runtime' / 'bin' / name
                path.write_text('#!/bin/sh\nexit 1\n')
                path.chmod(0o755)
            (bundle / 'runtime' / 'share' / 'lima' / 'fixture').write_text('fixture\n')
            (bundle / 'source-revision').write_text('a' * 40 + '\n')
            (bundle / 'go-version').write_text('fixture\n')
            files = ['bin/garden-owner-key', 'bin/garden-foundation', 'bin/garden-ledger', 'bin/garden-backup', 'bin/garden-recovery-extract', 'bin/garden-recovery-check', 'bin/garden-service-tls', 'bin/garden-runtime-audit', 'migrations/001.sql', 'garden-service-local.sh', 'garden-synthetic-restore.sh', 'garden-synthetic-recovered-service.sh', 'source-revision', 'go-version', 'runtime/bin/colima', 'runtime/bin/docker', 'runtime/bin/limactl', 'runtime/bin/lima', 'runtime/share/lima/fixture', 'client/fixture', 'migration-tools/fixture']
            (bundle / 'contents.sha256').write_text(''.join(hashlib.sha256((bundle / name).read_bytes()).hexdigest() + '  ' + name + '\n' for name in files))
            public = root / 'public'
            public.write_text('A' * 43 + '=\n')
            fake = root / 'fake'
            fake.mkdir()
            for name, body in {'id': 'case "$1" in -un) echo garden-service;; -u) echo 503;; esac',
                               'stat': 'echo 503',
                               'openssl': 'echo 1234567890abcdef12345678'}.items():
                path = fake / name
                path.write_text('#!/bin/sh\n' + body + '\n')
                path.chmod(0o755)
            env = dict(os.environ, HOME=str(home), PATH=str(fake) + os.pathsep + os.environ['PATH'])
            def invoke(*args):
                return subprocess.run(['sh', str(script), *args], env=env, capture_output=True, text=True)
            executable = bundle / 'bin' / 'garden-ledger'
            original = executable.read_bytes()
            executable.write_bytes(b'tampered')
            damaged = invoke('init', str(public))
            self.assertNotEqual(damaged.returncode, 0)
            self.assertFalse((home / '.garden-operational-synthetic').exists())
            executable.write_bytes(original)
            first = invoke('init', str(public))
            self.assertEqual(first.returncode, 0, first.stderr)
            marker = home / '.garden-operational-synthetic' / 'initialized'
            before = marker.read_bytes()
            second = invoke('init', str(public))
            self.assertNotEqual(second.returncode, 0)
            self.assertEqual(marker.read_bytes(), before)
            status = invoke('status')
            self.assertEqual(status.returncode, 0, status.stderr)
            self.assertIn('has not been created', status.stdout)

            architecture_env = dict(env, GARDEN_LOCAL_PROFILE='architecture-local')
            architecture = subprocess.run(['sh', str(script), 'init', str(public)], env=architecture_env, capture_output=True, text=True)
            self.assertEqual(architecture.returncode, 0, architecture.stderr)
            actual_state = home / '.garden-operational-architecture'
            self.assertTrue((actual_state / 'initialized').exists())
            self.assertEqual((actual_state / 'active-revision').read_text().strip(), 'a' * 40)
            self.assertRegex((actual_state / 'profile').read_text().strip(), r'^gardenarch-[0-9a-f]{16}$')
            self.assertEqual(marker.read_bytes(), before)
            self.assertNotEqual(subprocess.run(['sh', str(script), 'backup'], env=architecture_env, capture_output=True).returncode, 0)
            self.assertNotEqual(subprocess.run(['sh', str(script), 'schema-upgrade', 'backup-fixture'], env=architecture_env, capture_output=True).returncode, 0)
            bad_env = dict(env, GARDEN_LOCAL_PROFILE='unexpected')
            self.assertNotEqual(subprocess.run(['sh', str(script), 'status'], env=bad_env, capture_output=True).returncode, 0)

            state = home / '.garden-operational-synthetic'
            (state / 'ledger.pid').write_text('1234\n')
            blocked = invoke('promote')
            self.assertNotEqual(blocked.returncode, 0)
            (state / 'ledger.pid').unlink()
            recovered = state / ('recovery-' + 'a' * 24)
            recovered.mkdir()
            (recovered / 'ledger.pid').write_text('1234\n')
            self.assertNotEqual(invoke('promote').returncode, 0)
            self.assertNotEqual(invoke('stop-db').returncode, 0)
            (recovered / 'ledger.pid').unlink()
            audit = bundle / 'bin' / 'garden-runtime-audit'
            original_audit = audit.read_bytes()
            audit.write_text('#!/bin/sh\nexit 1\n')
            (bundle / 'contents.sha256').write_text(''.join(hashlib.sha256((bundle / name).read_bytes()).hexdigest() + '  ' + name + '\n' for name in files))
            rejected = invoke('promote')
            self.assertNotEqual(rejected.returncode, 0)
            self.assertTrue((state / 'bin' / 'garden-ledger').exists())
            self.assertFalse((state / 'promotion-in-progress').exists())
            audit.write_bytes(original_audit)
            (bundle / 'contents.sha256').write_text(''.join(hashlib.sha256((bundle / name).read_bytes()).hexdigest() + '  ' + name + '\n' for name in files))
            promoted = invoke('promote')
            self.assertEqual(promoted.returncode, 0, promoted.stderr)
            self.assertTrue((state / 'bin' / 'garden-ledger').exists())
            self.assertTrue((state / 'runtime' / 'bin' / 'colima').exists())
            self.assertTrue(any((state / 'releases').glob('previous-*')))
            self.assertFalse((state / 'promotion-in-progress').exists())


if __name__ == '__main__':
    unittest.main()
