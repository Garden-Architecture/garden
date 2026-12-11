import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time
import unittest

REPOSITORY = Path(__file__).resolve().parents[1]
SCRIPT = (REPOSITORY / 'scripts' / 'synthetic-garden.sh').read_text()
FIXTURE = 'c' * 32
UNRELATED_FIXTURE = 'e' * 32
SOURCE = '1a2b3c4d' * 8
RECOVERY = '9f8e7d6c' * 8
UNRELATED = '77777777' * 8
SOURCE_START = '2026-12-09T03:00:00.000000123Z'
RECOVERY_START = '2026-12-09T03:00:05.900000456Z'
UNRELATED_START = '2026-12-09T02:00:00.000000789Z'

STUB_DOCKER = (r'''#!~PYTHON~
import os, sys
state = os.environ['STUB_STATE']
with open(os.path.join(state, 'calls'), 'a') as log:
    log.write('docker ' + ' '.join(sys.argv[1:]) + '\n')
args = sys.argv[1:]
if args[0] == 'run':
    counter = os.path.join(state, 'runs')
    count = int(open(counter).read()) + 1 if os.path.exists(counter) else 1
    open(counter, 'w').write(str(count))
    for index, item in enumerate(args):
        if item.startswith('garden.synthetic.fixture='):
            open(os.path.join(state, 'fixture'), 'w').write(item.split('=', 1)[1])
    print({1: SOURCE_ID, 2: RECOVERY_ID}.get(count, 'unexpected'))
elif args[0] == 'inspect':
    identity = {SOURCE_ID: ('source', SOURCE_START), RECOVERY_ID: ('recovery', RECOVERY_START),
                UNRELATED_ID: ('recovery', UNRELATED_START)}[args[-1]]
    fixture = open(os.path.join(state, 'fixture')).read() if args[-1] in (SOURCE_ID, RECOVERY_ID) else UNRELATED_LABEL
    if 'Labels' in args[args.index('--format') + 1]:
        print(fixture + '|' + identity[0] + '|' + identity[1])
    else:
        print(identity[1])
elif args[0] == 'stop':
    with open(os.path.join(state, 'stopped'), 'a') as log:
        log.write('stopped ' + args[1] + '\n')
elif args[0] == 'port':
    print('127.0.0.1:41001' if args[1] == SOURCE_ID else '127.0.0.1:41002')
''')

STUB_GO = '#!/bin/sh\necho started > "$STUB_STATE/go-started"\nexit 0\n'

def render(template, values):
    body = template
    for token, value in sorted(values.items(), key=lambda item: -len(item[0])):
        body = body.replace(token, repr(value) if token.endswith(('_ID', '_START', '_LABEL')) else value)
    return body

class SyntheticGardenCleanupTests(unittest.TestCase):
    def prepare(self, tmp):
        tmp = Path(tmp)
        bin_dir = tmp / 'bin'; bin_dir.mkdir()
        docker = bin_dir / 'docker'
        docker.write_text(render(STUB_DOCKER, {
            '~PYTHON~': sys.executable, 'SOURCE_ID': SOURCE, 'RECOVERY_ID': RECOVERY, 'UNRELATED_ID': UNRELATED,
            'SOURCE_START': SOURCE_START, 'RECOVERY_START': RECOVERY_START, 'UNRELATED_START': UNRELATED_START,
            'UNRELATED_LABEL': UNRELATED_FIXTURE}))
        docker.chmod(0o755)
        go = bin_dir / 'go'; go.write_text(STUB_GO); go.chmod(0o755)
        root = tmp / 'repo'; (root / 'components' / 'registry' / 'node_modules').mkdir(parents=True)
        (root / 'scripts').mkdir()
        (root / 'scripts' / 'synthetic-garden.sh').write_text(SCRIPT)
        (root / 'scripts' / 'with-dev-storage.py').write_text((REPOSITORY / 'scripts' / 'with-dev-storage.py').read_text())
        (tmp / 'state').mkdir()
        return root, bin_dir

    def environment(self, tmp, bin_dir):
        env = dict(os.environ)
        env.update(PATH=f'{bin_dir}:{env["PATH"]}', GARDEN_SYNTHETIC_DOCKER=str(bin_dir / 'docker'),
                   GARDEN_DEV_STORAGE=str(Path(tmp) / 'storage'), STUB_STATE=str(Path(tmp) / 'state'))
        return env

    def test_completed_run_stops_only_its_own_exact_containers(self):
        with tempfile.TemporaryDirectory(prefix='garden-synthetic-cleanup-') as tmp:
            root, bin_dir = self.prepare(tmp)
            result = subprocess.run(['sh', 'scripts/synthetic-garden.sh'], cwd=root, env=self.environment(tmp, bin_dir), text=True, capture_output=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            stopped = (Path(tmp) / 'state' / 'stopped').read_text().splitlines()
            self.assertEqual(stopped, [f'stopped {SOURCE}', f'stopped {RECOVERY}'])

    def test_signal_handler_cleans_up_then_stops_execution(self):
        with tempfile.TemporaryDirectory(prefix='garden-synthetic-cleanup-') as tmp:
            root, bin_dir = self.prepare(tmp)
            process = subprocess.Popen(['sh', 'scripts/synthetic-garden.sh'], cwd=root, env=self.environment(tmp, bin_dir),
                                       text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True)
            started = Path(tmp) / 'state' / 'go-started'
            for _ in range(400):
                if started.exists(): break
                time.sleep(0.025)
            self.assertTrue(started.exists(), 'script never reached the synthetic run')
            process.send_signal(signal.SIGTERM)
            out, err = process.communicate(timeout=20)
            self.assertEqual(process.returncode, 143, err)
            stopped = (Path(tmp) / 'state' / 'stopped').read_text().splitlines()
            # A signal may run cleanup through both its trap and EXIT, so each
            # owned container must be stopped at least once and never a foreign one.
            self.assertIn(f'stopped {SOURCE}', stopped)
            self.assertIn(f'stopped {RECOVERY}', stopped)
            self.assertTrue(set(stopped) <= {f'stopped {SOURCE}', f'stopped {RECOVERY}'}, stopped)
