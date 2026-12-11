"""Exercise the actual local Colima dependency check without starting a VM."""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


class ColimaDependencyTests(unittest.TestCase):
    def test_packaged_lima_launcher_passes_real_dependency_check(self):
        colima = Path('/opt/homebrew/Cellar/colima/0.9.1/bin/colima')
        limactl = Path('/opt/homebrew/Cellar/lima/2.0.2/bin/limactl')
        lima = Path('/opt/homebrew/Cellar/lima/2.0.2/bin/lima')
        if not all(p.exists() for p in (colima, limactl, lima)):
            self.skipTest('pinned local runtime not installed')
        with tempfile.TemporaryDirectory(prefix='garden-colima-dependencies-') as temp:
            root = Path(temp)
            binary = root / 'bin'
            home = root / 'home'
            binary.mkdir()
            home.mkdir()
            shutil.copy(colima, binary / 'colima')
            shutil.copy(lima, binary / 'lima')
            info = subprocess.run([str(limactl), 'info'], check=True, capture_output=True).stdout
            (root / 'info.json').write_bytes(info)
            (binary / 'limactl').write_text('#!/bin/sh\nif [ "$1" = info ]; then cat "$HOME/../info.json"; exit 0; fi\necho "fixture limactl deliberately stopped: $*" >&2\nexit 1\n')
            (binary / 'docker').write_text('#!/bin/sh\nexit 1\n')
            for name in ('limactl', 'docker'):
                (binary / name).chmod(0o755)
            env = {'HOME': str(home), 'PATH': str(binary) + ':/usr/bin:/bin:/usr/sbin:/sbin', 'USER': os.environ.get('USER', 'fixture')}
            args = [str(binary / 'colima'), 'start', 'garden-fixture', '--vm-type', 'vz', '--cpus', '2', '--memory', '2', '--disk', '10']
            passed = subprocess.run(args, env=env, capture_output=True, text=True, timeout=20)
            self.assertNotEqual(passed.returncode, 0)
            self.assertIn('fixture limactl deliberately stopped', passed.stderr)
            self.assertNotIn('lima not found', passed.stderr)
            (binary / 'lima').unlink()
            missing = subprocess.run(args, env=env, capture_output=True, text=True, timeout=20)
            self.assertNotEqual(missing.returncode, 0)
            self.assertIn('lima not found', missing.stderr)


if __name__ == '__main__':
    unittest.main()
