import os
import pty
import select
import signal
import subprocess
import termios
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

class OwnerBackupTerminalTests(unittest.TestCase):
    def test_passphrase_prompt_does_not_echo(self):
        temp = tempfile.TemporaryDirectory(prefix='garden-owner-prompt-')
        binary = str(Path(temp.name) / 'owner-key.test')
        subprocess.run(['go', 'test', '-c', '-o', binary, './cmd/garden-owner-key'], cwd=ROOT, check=True, capture_output=True)
        master, slave = pty.openpty()
        env = dict(os.environ, GARDEN_TEST_OWNER_PROMPT='1')
        process = subprocess.Popen([binary, '-test.v', '-test.run', '^TestTerminalPassphraseHelper$', '-test.count=1'], cwd=ROOT, env=env, stdin=slave, stdout=slave, stderr=slave, close_fds=True)
        os.close(slave)
        output = bytearray()
        secret = b'synthetic-only-passphrase'
        deadline = time.monotonic() + 45
        try:
            for prompt in (b'Backup passphrase (not echoed): ', b'Repeat backup passphrase (not echoed): '):
                while prompt not in output:
                    if time.monotonic() > deadline:
                        self.fail('Terminal prompt timed out')
                    ready, _, _ = select.select([master], [], [], 0.5)
                    if ready:
                        try: chunk = os.read(master, 4096)
                        except OSError: chunk = b''
                        if not chunk: self.fail('Terminal prompt exited early: ' + output.decode(errors='replace'))
                        output.extend(chunk)
                os.write(master, secret + b'\n')
            process.wait(timeout=max(1, deadline-time.monotonic()))
            while select.select([master], [], [], 0)[0]:
                try: chunk = os.read(master, 4096)
                except OSError: break
                if not chunk: break
                output.extend(chunk)
            self.assertEqual(process.returncode, 0, output.decode(errors='replace'))
            self.assertNotIn(secret, output)
        finally:
            if process.poll() is None: process.kill(); process.wait()
            os.close(master)
            temp.cleanup()

    def test_interrupt_restores_terminal_echo(self):
        with tempfile.TemporaryDirectory(prefix='garden-owner-prompt-') as temp:
            binary = str(Path(temp) / 'owner-key.test')
            subprocess.run(['go', 'test', '-c', '-o', binary, './cmd/garden-owner-key'], cwd=ROOT, check=True, capture_output=True)
            master, slave = pty.openpty()
            env = dict(os.environ, GARDEN_TEST_OWNER_PROMPT='1')
            process = subprocess.Popen([binary, '-test.run', '^TestTerminalPassphraseHelper$'], cwd=ROOT, env=env, stdin=slave, stdout=slave, stderr=slave, close_fds=True)
            try:
                output = bytearray(); deadline = time.monotonic() + 20
                while b'Backup passphrase (not echoed): ' not in output:
                    if time.monotonic() > deadline: self.fail('Terminal prompt timed out')
                    ready, _, _ = select.select([master], [], [], 0.5)
                    if ready: output.extend(os.read(master, 4096))
                self.assertFalse(termios.tcgetattr(slave)[3] & termios.ECHO)
                process.send_signal(signal.SIGINT)
                process.wait(timeout=5)
                self.assertNotEqual(process.returncode, 0)
                self.assertTrue(termios.tcgetattr(slave)[3] & termios.ECHO)
            finally:
                if process.poll() is None: process.kill(); process.wait()
                os.close(master); os.close(slave)

if __name__ == '__main__':
    unittest.main()
