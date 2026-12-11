import os
from pathlib import Path
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]


class DockerPreflightTests(unittest.TestCase):
    def test_unavailable_docker_does_not_create_state(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            docker = root / 'docker'
            docker.write_text('#!/bin/sh\nexit 1\n')
            docker.chmod(0o755)
            env = dict(os.environ, PATH=str(root) + os.pathsep + os.environ['PATH'])
            for script, state in (('first-garden.sh', '.garden-first'),
                                  ('dev-garden.sh', '.garden-dev')):
                with self.subTest(script=script):
                    result = subprocess.run(['sh', str(ROOT / 'scripts' / script), 'provision'],
                                            cwd=root, env=env, capture_output=True, text=True)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn('Docker is unavailable or access is denied', result.stderr)
                    self.assertFalse((root / state).exists())


if __name__ == '__main__':
    unittest.main()
