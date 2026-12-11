"""Optional disposable-server exercise of the synthetic restore script."""
import hashlib
from contextlib import nullcontext
import io
import json
import os
from pathlib import Path
import shutil
import shlex
import subprocess
import tarfile
import tempfile
import time
import unittest
import uuid

ROOT = Path(__file__).resolve().parents[1]
IMAGE = 'postgres@sha256:0027bef26712baaee437a4ea48fdf3d2d2e2bc5f0d81615374408ca320f3c7e3'

@unittest.skipUnless(os.environ.get('GARDEN_TEST_RESTORE_SCRIPT') == '1', 'disposable Docker restore test not requested')
class SyntheticRestoreTests(unittest.TestCase):
    def test_restore_to_new_server_without_modifying_source(self):
        docker = shutil.which('docker')
        self.assertIsNotNone(docker)
        docker_host = subprocess.check_output([docker, 'context', 'inspect', '--format', '{{.Endpoints.docker.Host}}'], text=True).strip()
        subprocess.run([docker, 'image', 'inspect', IMAGE], check=True, stdout=subprocess.DEVNULL)
        selected = os.environ.get('GARDEN_TEST_RESTORE_PROFILE', 'synthetic')
        if selected not in ('synthetic', 'architecture-local'):
            self.fail('invalid fixture profile')
        actual = selected == 'architecture-local'
        db_name = 'garden_architecture_local' if actual else 'garden_local_synthetic'
        state_name = '.garden-operational-architecture' if actual else '.garden-operational-synthetic'
        label = 'garden.architecture.profile' if actual else 'garden.synthetic.profile'
        profile = ('gardenarch-' if actual else 'gardenop-') + uuid.uuid4().hex[:24]
        recovery = 'recovery-' + uuid.uuid4().hex[:24]
        source = subprocess.check_output([docker, 'run', '-d', '--rm', '--label', f'{label}={profile}', '-e', 'POSTGRES_USER=garden_foundation_writer', '-e', 'POSTGRES_PASSWORD=' + 'a'*48, '-e', 'POSTGRES_DB=' + db_name, IMAGE], text=True).strip()
        target = None
        try:
            for _ in range(60):
                ready = subprocess.run([docker, 'exec', source, 'psql', '-v', 'ON_ERROR_STOP=1', '-U', 'garden_foundation_writer', '-d', db_name, '-At', '-c', 'SELECT 1'], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                if ready.returncode == 0:
                    break
                time.sleep(1)
            else:
                self.fail('fixture PostgreSQL not ready')
            def sql(value):
                subprocess.run([docker, 'exec', '-i', source, 'psql', '-v', 'ON_ERROR_STOP=1', '-U', 'garden_foundation_writer', '-d', db_name], input=value, text=True, stdout=subprocess.DEVNULL, check=True)
            migrations = sorted((ROOT / 'migrations').glob('*.sql'))
            for schema in ('garden_people', 'garden_product', 'garden_decision'):
                sql(f'CREATE SCHEMA {schema};')
                for migration in migrations:
                    sql(f'SET search_path TO {schema};\n' + migration.read_text())
            sql("INSERT INTO garden_product.operations (op_id,actor_id,capabilities,plan_id,plan_hash,class,changes_json) VALUES ('synthetic-op','actor','[]','plan','hash',1,'[]');")
            material = b'synthetic archived evidence'
            material_id = hashlib.sha256(material).hexdigest()
            ref = 'garden-material://sha256/' + material_id
            changes = json.dumps([
                {'kind': 'CreateNode', 'payload': {'node_id': 'synthetic:node', 'title': 'Synthetic', 'meta': {}}},
                {'kind': 'CreateMaterial', 'payload': {'material_id': 'synthetic:material', 'node_id': 'synthetic:node', 'content_ref': ref, 'hash': 'sha256:' + material_id, 'byte_size': len(material), 'media_type': 'text/plain', 'meta': {'title': 'Synthetic'}}},
            ])
            sql(f"INSERT INTO garden_product.operations (seq,op_id,actor_id,capabilities,plan_id,plan_hash,class,changes_json) VALUES (2,'synthetic-material-op','actor','[]','material-plan','hash',1,'{changes}'::jsonb);")
            sql("SELECT setval(pg_get_serial_sequence('garden_product.operations','seq'),2,true);")
            sql("INSERT INTO garden_product.nodes (node_id,title,meta_json,created_seq) VALUES ('synthetic:node','Synthetic','{}',2);")
            sql(f"INSERT INTO garden_product.materials (material_id,node_id,content_ref,media_type,byte_size,hash,meta_json,created_seq) VALUES ('synthetic:material','synthetic:node','{ref}','text/plain',{len(material)},'sha256:{material_id}','{{\"title\":\"Synthetic\"}}',2);")
            dump = subprocess.check_output([docker, 'exec', source, 'pg_dump', '-U', 'garden_foundation_writer', '--format=custom', '--no-owner', '--no-privileges', '--schema=garden_people', '--schema=garden_product', '--schema=garden_decision', db_name])
            # Retain the unique, marked test root; never implicitly remove a
            # temporary tree containing recovery artifacts.
            temp = tempfile.mkdtemp(prefix='garden-restore-test-')
            Path(temp, '.session-marker').write_text(profile + '\n')
            with nullcontext(temp) as temp:
                root = Path(temp); home = root / 'home'; home.mkdir(); state = home / state_name; state.mkdir(mode=0o700)
                (state / 'bin').mkdir(); (state / 'runtime' / 'bin').mkdir(parents=True)
                for name, value in {'initialized': 'synthetic', 'profile': profile, 'database': source}.items():
                    (state / name).write_text(value + '\n')
                archive = root / 'archive.tar'
                values = {f'config/password-{name}': 'a'*48 for name in ('foundation', 'product', 'reader', 'admin', 'decision')}
                values.update({'ledger.dump': dump, 'external-references.txt': '', 'config/owner-public': 'fixture', 'config/active-revision': 'fixture', 'config/service.crt': 'fixture', 'config/service.key': 'fixture', 'config/recovery.crt': 'fixture'})
                values['evidence/' + material_id] = material
                with tarfile.open(archive, 'w') as out:
                    for name, value in values.items():
                        data = value if isinstance(value, bytes) else value.encode()
                        header = tarfile.TarInfo(name); header.size = len(data); header.mode = 0o600
                        out.addfile(header, io.BytesIO(data))
                digest = hashlib.sha256(archive.read_bytes()).hexdigest()
                def executable(path, body):
                    path.write_text('#!/bin/sh\n' + body + '\n'); path.chmod(0o755)
                fake = root / 'fake'; fake.mkdir()
                executable(fake / 'id', 'case "$1" in -un) echo garden-service;; -u) echo 503;; esac')
                executable(fake / 'stat', 'echo 503')
                executable(state / 'bin' / 'garden-runtime-audit', 'exit 0')
                executable(state / 'bin' / 'garden-recovery-check', 'exit 0')
                executable(state / 'bin' / 'garden-recovery-extract', f'mkdir "$HOME/{state_name}/$3" && tar -xf "$1" -C "$HOME/{state_name}/$3"')
                executable(state / 'runtime' / 'bin' / 'colima', 'exit 0')
                executable(state / 'runtime' / 'bin' / 'docker', f'shift 2; exec {shlex.quote(docker)} --host {shlex.quote(docker_host)} "$@"')
                env = dict(os.environ, HOME=str(home), PATH=str(fake)+os.pathsep+os.environ['PATH'], GARDEN_LOCAL_PROFILE=selected)
                result = subprocess.run(['sh', str(ROOT / 'scripts/garden-synthetic-restore.sh'), str(archive), digest, recovery], env=env, text=True, capture_output=True, timeout=120)
                record = state / recovery / 'target-container'
                if record.exists(): target = record.read_text().strip()
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertEqual((state / recovery / 'evidence' / material_id).read_bytes(), material)
                self.assertTrue(target and target != source)
                self.assertIn('Source and restored table contents match', result.stdout)
                restored_material = subprocess.check_output([docker, 'exec', target, 'psql', '-U', 'garden_foundation_writer', '-d', db_name, '-At', '-F', '|', '-c', "SELECT content_ref,hash FROM garden_product.materials WHERE material_id='synthetic:material'"], text=True).strip()
                self.assertEqual(restored_material, ref + '|sha256:' + material_id)
                port_output = subprocess.check_output([docker, 'port', target, '5432/tcp'], text=True).strip()
                port = port_output.rsplit(':', 1)[-1]
                test_env = dict(os.environ, GARDEN_TEST_RECOVERY_DSN='postgres://garden_foundation_writer:' + 'a'*48 + '@127.0.0.1:' + port + '/' + db_name + '?sslmode=disable', GARDEN_TEST_RECOVERY_MATERIAL_ROOT=str(state / recovery / 'evidence'), GARDEN_TEST_RECOVERY_PROFILE=selected)
                subprocess.run(['go', 'test', '-count=1', '-run', '^TestLiveRecoveredProjections$', './cmd/garden-recovery-check'], cwd=ROOT, env=test_env, check=True, timeout=60)
                restored_evidence = state / recovery / 'evidence' / material_id
                restored_evidence.write_bytes(b'corrupt synthetic evidence')
                corrupt = subprocess.run(['go', 'test', '-count=1', '-run', '^TestLiveRecoveredProjections$', './cmd/garden-recovery-check'], cwd=ROOT, env=test_env, capture_output=True, text=True, timeout=60)
                self.assertNotEqual(corrupt.returncode, 0)
                restored_evidence.write_bytes(material)
                repeat = subprocess.run(['sh', str(ROOT / 'scripts/garden-synthetic-restore.sh'), str(archive), digest, recovery], env=env, text=True, capture_output=True, timeout=30)
                self.assertNotEqual(repeat.returncode, 0)
        finally:
            def remove_exact(container, expected_label, expected_value):
                if not container or len(container) != 64 or any(c not in '0123456789abcdef' for c in container):
                    return
                inspected = subprocess.run([docker, 'inspect', '--format', '{{.Id}}|{{index .Config.Labels "' + expected_label + '"}}', container], capture_output=True, text=True)
                if inspected.returncode == 0 and inspected.stdout.strip() == container + '|' + expected_value:
                    subprocess.run([docker, 'rm', '-f', '-v', container], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
            remove_exact(target, 'garden.architecture.recovery' if actual else 'garden.synthetic.recovery', recovery)
            remove_exact(source, label, profile)
