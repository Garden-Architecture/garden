import os
from pathlib import Path
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = (
    'scripts/garden-service-local.sh',
    'scripts/garden-synthetic-restore.sh',
    'scripts/garden-synthetic-recovered-service.sh',
    'scripts/build-local-release.sh',
)


def stat_uid_definition(path):
    script = path.read_text()
    marker = 'stat_uid() {\n'
    start = script.index(marker)
    end = script.index('\n}\n', start) + len('\n}\n')
    return script[start:end]


class ScriptStatPortabilityTests(unittest.TestCase):
    def test_ownership_helper_supports_gnu_and_bsd_stat(self):
        for relative in SCRIPTS:
            definition = stat_uid_definition(ROOT / relative)
            for flavor in ('gnu', 'bsd'):
                with self.subTest(script=relative, flavor=flavor):
                    with tempfile.TemporaryDirectory(prefix='garden-stat-helper-') as temp:
                        base = Path(temp)
                        fake = base / 'fake'
                        fake.mkdir()
                        target = base / 'target'
                        target.write_text('synthetic fixture\n')
                        stat = fake / 'stat'
                        uid = os.getuid()
                        if flavor == 'gnu':
                            stat.write_text(f'''#!/bin/sh
case "$1" in
 --version) exit 0;;
 -c) [ "$2" = '%u' ] || exit 1; printf '%s\\n' '{uid}' ;;
 *) exit 1;;
esac
''')
                        else:
                            stat.write_text(f'''#!/bin/sh
case "$1" in
 --version) exit 1;;
 -f) [ "$2" = '%u' ] || exit 1; printf '%s\\n' '{uid}' ;;
 *) exit 1;;
esac
''')
                        stat.chmod(0o755)
                        env = dict(os.environ, PATH=str(fake) + os.pathsep + os.environ['PATH'])
                        result = subprocess.run(['sh', '-c', definition + '\nstat_uid "$1"', 'sh', str(target)], env=env, capture_output=True, text=True)
                        self.assertEqual(result.returncode, 0, result.stderr)
                        self.assertEqual(result.stdout.strip(), str(uid))

    def test_ownership_helper_fails_closed_without_stat(self):
        with tempfile.TemporaryDirectory(prefix='garden-stat-missing-') as temp:
            base = Path(temp)
            fake = base / 'fake'
            fake.mkdir()
            stat = fake / 'stat'
            stat.write_text('#!/bin/sh\nexit 1\n')
            stat.chmod(0o755)
            target = base / 'target'
            target.write_text('synthetic fixture\n')
            env = dict(os.environ, PATH=str(fake) + os.pathsep + os.environ['PATH'])
            definition = stat_uid_definition(ROOT / SCRIPTS[0])
            result = subprocess.run(['sh', '-c', definition + '\nstat_uid "$1"', 'sh', str(target)], env=env, capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(result.stdout.strip(), '')


if __name__ == '__main__':
    unittest.main()
