import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

SCRIPT = Path(__file__).resolve().parents[1] / 'scripts' / 'with-dev-storage.py'

class DevelopmentStorageTests(unittest.TestCase):
    def test_cache_locations_and_override(self):
        with tempfile.TemporaryDirectory(prefix='garden-dev-storage-test-') as tmp:
            root = Path(tmp) / 'path with spaces'
            env = dict(os.environ, GARDEN_DEV_STORAGE=str(root))
            code = 'import json,os; print(json.dumps({k:os.environ[k] for k in ("GOCACHE","GOMODCACHE","GOBIN","TMPDIR","GOTMPDIR","npm_config_cache","XDG_CACHE_HOME","PYTHONPYCACHEPREFIX")}))'
            result = subprocess.run(['python3', str(SCRIPT), '--', 'python3', '-c', code], env=env, text=True, capture_output=True, check=True)
            values = json.loads(result.stdout)
            root = root.resolve()
            for value in values.values():
                path = Path(value)
                self.assertTrue(path.is_relative_to(root))
                self.assertEqual(path.stat().st_mode & 0o777, 0o700)
            self.assertEqual(values['TMPDIR'], values['GOTMPDIR'])
            self.assertEqual(root.stat().st_mode & 0o777, 0o700)

    def test_rejects_symlink_and_shared_directory(self):
        with tempfile.TemporaryDirectory(prefix='garden-dev-storage-test-') as tmp:
            root = Path(tmp); shared = root / 'shared'; shared.mkdir(); shared.chmod(0o755)
            link = root / 'link'; link.symlink_to(shared, target_is_directory=True)
            for candidate in (shared, link):
                result = subprocess.run(['python3', str(SCRIPT), '--', 'true'], env=dict(os.environ, GARDEN_DEV_STORAGE=str(candidate)), capture_output=True, text=True)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn('owner-only directory', result.stderr)

    def test_rejects_relative_storage_path(self):
        result = subprocess.run(['python3', str(SCRIPT), '--', 'true'], env=dict(os.environ, GARDEN_DEV_STORAGE='relative'), capture_output=True, text=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('absolute path', result.stderr)
