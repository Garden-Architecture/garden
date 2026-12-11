import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]

class RecoveredServiceGuardTests(unittest.TestCase):
    def test_rejects_invalid_and_misidentified_target(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp); home = base / 'home'; home.mkdir(); state = home / '.garden-operational-synthetic'; state.mkdir()
            (state / 'bin').mkdir(); (state / 'runtime' / 'bin').mkdir(parents=True)
            recovery = 'recovery-' + 'a'*24; target = state / recovery; target.mkdir(); (target / 'config').mkdir()
            (target / 'comparison.txt').write_text('fixture'); (target / 'target-container').write_text('f'*64); (state / 'profile').write_text('gardenop-'+'b'*24)
            fake = base / 'fake'; fake.mkdir()
            def executable(path, body):
                path.write_text('#!/bin/sh\n' + body + '\n'); path.chmod(0o755)
            executable(fake / 'id', 'case "$1" in -un) echo garden-service;; -u) echo 503;; esac')
            executable(fake / 'stat', 'echo 503')
            executable(state / 'bin' / 'garden-runtime-audit', 'exit 0')
            executable(state / 'runtime' / 'bin' / 'colima', 'exit 0')
            executable(state / 'runtime' / 'bin' / 'docker', 'echo wrong-target')
            env = dict(os.environ, HOME=str(home), PATH=str(fake)+os.pathsep+os.environ['PATH'])
            script = str(ROOT / 'scripts/garden-synthetic-recovered-service.sh')
            invalid = subprocess.run(['sh', script, 'ledger-start', '../bad'], env=env, capture_output=True, text=True)
            self.assertNotEqual(invalid.returncode, 0)
            wrong = subprocess.run(['sh', script, 'ledger-start', recovery], env=env, capture_output=True, text=True)
            self.assertNotEqual(wrong.returncode, 0)
            self.assertIn('Recovery server identity unavailable', wrong.stderr)
            self.assertFalse((target / 'ledger.pid').exists())

    def test_recovered_target_uses_retained_prior_binary(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp); home = base / 'home'; home.mkdir(); state = home / '.garden-operational-synthetic'; state.mkdir()
            (state / 'bin').mkdir(); (state / 'runtime' / 'bin').mkdir(parents=True)
            recovery = 'recovery-' + 'a'*24; target = state / recovery; target.mkdir(); (target / 'config').mkdir(); (target / 'pinned-bin').mkdir(); (target / 'service-tls').mkdir()
            (target / 'comparison.txt').write_text('fixture'); (target / 'target-container').write_text('f'*64); (state / 'profile').write_text('gardenop-'+'b'*24)
            for name in ('owner-public','password-product','password-reader','password-admin','password-decision'): (target / 'config' / name).write_text('fixture')
            for name in ('service.crt','service.key'): (target / 'service-tls' / name).write_text('fixture')
            fake = base / 'fake'; fake.mkdir()
            def executable(path, body): path.write_text('#!/bin/sh\n' + body + '\n'); path.chmod(0o755)
            executable(fake / 'id', 'case "$1" in -un) echo garden-service;; -u) echo 503;; esac')
            executable(fake / 'stat', 'echo 503')
            executable(state / 'bin' / 'garden-runtime-audit', 'exit 0')
            executable(state / 'bin' / 'garden-ledger', 'echo WRONG >&2; exit 1')
            executable(target / 'pinned-bin' / 'garden-ledger', 'echo PINNED >&2; exit 1')
            executable(state / 'runtime' / 'bin' / 'colima', 'exit 0')
            executable(state / 'runtime' / 'bin' / 'docker', '''
shift 2
case "$1" in
 inspect) case "$3" in *garden.synthetic.recovery*) echo recovery-aaaaaaaaaaaaaaaaaaaaaaaa;; *garden.synthetic.source*) echo gardenop-bbbbbbbbbbbbbbbbbbbbbbbb;; *) echo true;; esac;;
 exec) exit 0;;
 port) echo 127.0.0.1:5432;;
esac''')
            env = dict(os.environ, HOME=str(home), PATH=str(fake)+os.pathsep+os.environ['PATH'])
            result = subprocess.run(['sh', str(ROOT/'scripts/garden-synthetic-recovered-service.sh'), 'ledger-start', recovery], env=env, capture_output=True, text=True, timeout=30)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('PINNED', result.stderr)
            self.assertNotIn('WRONG', result.stderr)

if __name__ == '__main__':
    unittest.main()
