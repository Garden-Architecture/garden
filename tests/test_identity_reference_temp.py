"""Exercise the identity-reference safety preflight without Docker."""
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import tempfile
import unittest

SCRIPT = Path(__file__).resolve().parents[1] / 'scripts' / 'verify-identity-reference.sh'

class IdentityReferenceTempTests(unittest.TestCase):
    def test_uid_check_does_not_depend_on_platform_stat_syntax(self):
        with tempfile.TemporaryDirectory(prefix='garden-identity-stat-test-') as tmp:
            fake = Path(tmp)
            # GNU stat can accept -f with incompatible meaning. If called, this
            # deliberately emits a nonnumeric result while returning success.
            stat = fake / 'stat'; stat.write_text('#!/bin/sh\necho filesystem-information\nexit 0\n'); stat.chmod(0o755)
            compose = fake / 'docker-compose'; compose.write_text('#!/bin/sh\nexit 42\n'); compose.chmod(0o755)
            mktemp = fake / 'mktemp'
            mktemp.write_text('#!/bin/sh\nprintf "%s\\n" "$2" > "$TEST_MKTEMP_LOG"\nexec ' + shlex.quote(shutil.which('mktemp')) + ' "$@"\n')
            mktemp.chmod(0o755)
            temp_base = fake / 'temp'; temp_base.mkdir()
            temp_log = fake / 'mktemp-argument'
            env = dict(os.environ, PATH=str(fake) + os.pathsep + os.environ['PATH'], TMPDIR=str(temp_base), TEST_MKTEMP_LOG=str(temp_log))
            result = subprocess.run(['sh', str(SCRIPT)], env=env, text=True, capture_output=True, timeout=20)
            self.assertNotEqual(result.returncode, 0)
            # A sandbox can block the intervening loopback port allocation.
            self.assertTrue('compose configuration rendering failed' in result.stderr or
                            'database port allocation failed' in result.stderr, result.stderr)
            self.assertNotIn('temporary directory ownership mismatch', result.stderr)
            self.assertEqual(Path(temp_log.read_text().strip()).parent, temp_base)
