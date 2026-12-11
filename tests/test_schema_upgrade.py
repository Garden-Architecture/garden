"""Disposable PostgreSQL exercise of the protected synthetic upgrade script."""
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import time
import unittest
import uuid

ROOT = Path(__file__).resolve().parents[1]
IMAGE = 'postgres@sha256:0027bef26712baaee437a4ea48fdf3d2d2e2bc5f0d81615374408ca320f3c7e3'


@unittest.skipUnless(os.environ.get('GARDEN_TEST_RESTORE_SCRIPT') == '1', 'disposable Docker test not requested')
class SchemaUpgradeTests(unittest.TestCase):
    def test_signed_backup_gate_atomic_upgrade_and_recovery_pin(self):
        docker = shutil.which('docker')
        host = subprocess.check_output([docker, 'context', 'inspect', '--format', '{{.Endpoints.docker.Host}}'], text=True).strip()
        profile = 'gardenop-' + uuid.uuid4().hex[:24]
        source = subprocess.check_output([docker, 'run', '-d', '--rm', '--label', f'garden.synthetic.profile={profile}', '-e', 'POSTGRES_USER=garden_foundation_writer', '-e', 'POSTGRES_PASSWORD=' + 'a'*48, '-e', 'POSTGRES_DB=garden_local_synthetic', IMAGE], text=True).strip()
        try:
            for _ in range(60):
                if subprocess.run([docker, 'exec', source, 'psql', '-v', 'ON_ERROR_STOP=1', '-U', 'garden_foundation_writer', '-d', 'garden_local_synthetic', '-At', '-c', 'SELECT 1'], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0: break
                time.sleep(1)
            else: self.fail('database unavailable')
            def sql(value):
                return subprocess.check_output([docker, 'exec', '-i', source, 'psql', '-v', 'ON_ERROR_STOP=1', '-U', 'garden_foundation_writer', '-d', 'garden_local_synthetic', '-At'], input=value, text=True)
            migrations = sorted((ROOT / 'migrations').glob('*.sql'))
            self.assertEqual(len(migrations), 13)
            for schema in ('garden_people', 'garden_product', 'garden_decision'):
                sql(f'CREATE SCHEMA {schema};')
                for migration in migrations[:9]: sql(f'SET search_path TO {schema};\n' + migration.read_text())
            sql("INSERT INTO garden_product.operations (op_id,actor_id,capabilities,plan_id,plan_hash,class,changes_json) VALUES ('prior','actor','[]','plan','hash',1,'[]');")
            sql("INSERT INTO garden_product.garden_ledger_identity (tenant_id,ledger_id,validator_id) VALUES ('garden.synthetic','product','garden.product.graph.v1');")
            with tempfile.TemporaryDirectory(prefix='garden-upgrade-') as tmp:
                root=Path(tmp); home=root/'home'; home.mkdir(); state=home/'.garden-operational-synthetic'; state.mkdir(mode=0o700)
                (state/'bin').mkdir(); (state/'runtime'/'bin').mkdir(parents=True); (state/'migrations').mkdir()
                for name,value in {'initialized':'synthetic','profile':profile,'database':source,'migrated':profile,'owner-public':'fixture'}.items(): (state/name).write_text(value+'\n')
                def executable(path, body): path.write_text('#!/bin/sh\n'+body+'\n'); path.chmod(0o755)
                executable(state/'bin'/'garden-runtime-audit', 'exit 0')
                for name in ('garden-foundation','garden-ledger'): executable(state/'bin'/name,'exit 0')
                executable(state/'runtime'/'bin'/'colima','exit 0')
                executable(state/'runtime'/'bin'/'docker',f'shift 2; exec {docker} --host {host} "$@"')
                for migration in migrations[:9]: shutil.copy(migration,state/'migrations'/migration.name)
                recovery=state/('recovery-'+'a'*24);recovery.mkdir();(recovery/'target-container').write_text('retained')
                bundle=root/'bundle'; (bundle/'bin').mkdir(parents=True); (bundle/'migrations').mkdir(); (bundle/'runtime'/'bin').mkdir(parents=True); (bundle/'runtime'/'share'/'lima').mkdir(parents=True); (bundle/'client').mkdir(); (bundle/'migration-tools').mkdir()
                for migration in migrations: shutil.copy(migration,bundle/'migrations'/migration.name)
                for name in ('garden-owner-key','garden-foundation','garden-ledger','garden-recovery-extract','garden-recovery-check','garden-service-tls','garden-runtime-audit'): executable(bundle/'bin'/name,'exit 0')
                executable(bundle/'bin'/'garden-backup','[ "$2" != backup-bad ]')
                for name in ('colima','docker','limactl','lima'): executable(bundle/'runtime'/'bin'/name,'exit 0')
                (bundle/'runtime'/'share'/'lima'/'fixture').write_text('fixture');(bundle/'client'/'fixture').write_text('fixture');(bundle/'migration-tools'/'fixture').write_text('fixture')
                for name in ('garden-service-local.sh','garden-synthetic-restore.sh','garden-synthetic-recovered-service.sh'): shutil.copy(ROOT/'scripts'/name,bundle/name)
                (bundle/'source-revision').write_text('a'*40+'\n');(bundle/'go-version').write_text('fixture\n')
                files=[]
                for folder in ('bin','migrations','runtime','client','migration-tools'): files.extend(p for p in (bundle/folder).rglob('*') if p.is_file())
                files.extend(bundle/name for name in ('garden-service-local.sh','garden-synthetic-restore.sh','garden-synthetic-recovered-service.sh','source-revision','go-version'))
                def manifest(): (bundle/'contents.sha256').write_text(''.join(hashlib.sha256(p.read_bytes()).hexdigest()+'  '+p.relative_to(bundle).as_posix()+'\n' for p in sorted(files)))
                manifest()
                fake=root/'fake';fake.mkdir();executable(fake/'id','case "$1" in -un) echo garden-service;; -u) echo 503;; esac');executable(fake/'stat','echo 503')
                env=dict(os.environ,HOME=str(home),PATH=str(fake)+os.pathsep+os.environ['PATH'])
                def invoke(backup): return subprocess.run(['sh',str(bundle/'garden-service-local.sh'),'schema-upgrade',backup],env=env,text=True,capture_output=True,timeout=120)
                self.assertNotEqual(invoke('backup-bad').returncode,0)
                self.assertEqual(sql("SELECT count(*) FROM information_schema.columns WHERE table_schema='garden_product' AND table_name='operations' AND column_name='validator_id';").strip(),'0')
                migration = bundle/'migrations'/'0011_validator_transition_guard.sql'
                original = migration.read_text(); migration.write_text(original+'\nSELECT nonexistent_synthetic_upgrade_function();\n'); manifest()
                self.assertNotEqual(invoke('backup-good').returncode,0)
                self.assertTrue((state/'schema-upgrade-in-progress').exists())
                self.assertEqual(sql("SELECT count(*) FROM information_schema.columns WHERE table_schema IN ('garden_people','garden_product','garden_decision') AND table_name='operations' AND column_name='validator_id';").strip(),'0')
                # This repair is confined to the disposable fixture after
                # confirming the transaction rolled back completely.
                (state/'schema-upgrade-in-progress').unlink(); migration.write_text(original); manifest()
                result=invoke('backup-good');self.assertEqual(result.returncode,0,result.stdout+result.stderr)
                self.assertEqual(sql("SELECT count(*) FROM information_schema.columns WHERE table_schema IN ('garden_people','garden_product','garden_decision') AND table_name='operations' AND column_name='validator_id';").strip(),'3')
                self.assertEqual(sql("SELECT count(*) FROM information_schema.tables WHERE table_schema IN ('garden_people','garden_product','garden_decision') AND table_name='dpop_proof_replay';").strip(),'3')
                self.assertEqual(sql("SELECT count(*) FROM garden_product.operations WHERE op_id='prior' AND validator_id IS NULL;").strip(),'1')
                with self.assertRaises(subprocess.CalledProcessError):
                    sql("INSERT INTO garden_product.operations (op_id,actor_id,capabilities,plan_id,plan_hash,class,changes_json) VALUES ('old-writer','actor','[]','old-plan','hash',1,'[]');")
                self.assertTrue((state/'schema-promotion-required').is_file());self.assertFalse((state/'schema-upgrade-in-progress').exists())
                self.assertTrue((recovery/'pinned-bin'/'garden-ledger').is_file())
                blocked = subprocess.run(['sh',str(bundle/'garden-service-local.sh'),'ledger-start'],env=env,text=True,capture_output=True,timeout=30)
                self.assertNotEqual(blocked.returncode,0)
                self.assertIn('Schema upgrade or promotion needs review',blocked.stderr)
                self.assertNotEqual(invoke('backup-good').returncode,0)
        finally:
            subprocess.run([docker,'rm','-f','-v',source],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,check=False)


if __name__ == '__main__': unittest.main()
