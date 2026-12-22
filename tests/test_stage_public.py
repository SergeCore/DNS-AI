"""Public transport tests. Synthetic input only; never use production state."""
import importlib.util
import json
import os
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'scripts'))
spec = importlib.util.spec_from_file_location('stage_public', ROOT/'scripts/stage_public.py')
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)

TIME = '2026-12-22T00:00:00+00:00'

class StageTests(unittest.TestCase):
    def stage_fixture(self, base, changed=False, status='hold'):
        r=base/'runtime'; (r/'config').mkdir(parents=True)
        for f in module.CONFIG:
            (r/'config'/f).write_text('{}' if f.endswith('.json') else 'example.com\n')
        for d in ('previous','backup'):
            (r/d).mkdir()
            (r/d/'hosts').write_text('8.8.8.8 example.com\n')
            (r/d/'adguard.txt').write_text('||example.com^$dnsrewrite=NOERROR;A;8.8.8.8\n')
            for n in module.STATE[2:] if d=='previous' else module.BACKUP[2:]:
                (r/d/n).write_text('{}')
        decision={'status':status,'run_id':'123-1','published_pairs':1,'published_domains':1,'checked_at':TIME}
        (r/'previous'/'last-decision.json').write_text(json.dumps({**decision,'last_successful_check':TIME,'last_dns_change':TIME}))
        g=r/'generated'; (g/'monitoring').mkdir(parents=True)
        (g/'hosts').write_text(('1.1.1.1' if changed else '8.8.8.8')+' example.com\n')
        (g/'adguard.txt').write_text('||example.com^$dnsrewrite=NOERROR;A;'+('1.1.1.1' if changed else '8.8.8.8')+'\n')
        for n in module.STATE[2:]:
            if n not in ('last-decision.json','history.json'):
                (g/n).write_text('{}')
        (g/'monitoring'/'history.json').write_text('[]')
        (g/'decision.json').write_text(json.dumps(decision))
        (g/'feed-integrity.json').write_text(json.dumps({k:0 for k in ('unexplained_removals','unverified_additions','duplicate_pairs')}))
        p=r/'public-preview'; (p/'monitoring').mkdir(parents=True)
        (p/'README.md').write_text('# Test preview\n')
        for f in module.DASHBOARD:
            (p/'monitoring'/f).write_text('<svg xmlns="http://www.w3.org/2000/svg"/>' if f.endswith('.svg') else '[]')
        (p/'monitoring'/'latest.json').write_text(json.dumps({'publication':status,'time':TIME,'counts':{'published_pairs':1,'published_domains':1},'regions':{'belarus':{'configured':False},'russia':{'configured':False}}}))
        stub=base/'check-engine'
        stub.write_text('#!/bin/sh\n[ -z "${DNS_AI_STATE_KEY+x}" ] || exit 91\n[ "$1" = check_artifacts ] || exit 92\n[ -s "$2" ] && [ -s "$3" ]\n')
        stub.chmod(0o700)
        return r,stub

    def execute(self, base, r, stub, key):
        return subprocess.run([sys.executable,str(ROOT/'scripts/stage_public.py'),'--root',str(r),'--output',str(base/'release'),'--engine',str(stub)],env={**os.environ,'DNS_AI_STATE_KEY':key.hex()},capture_output=True,text=True)

    def test_key_does_not_reach_engine_and_hold_preserves_snapshot(self):
        with tempfile.TemporaryDirectory() as d:
            base=Path(d); r,stub=self.stage_fixture(base)
            key=os.urandom(32)
            p=self.execute(base,r,stub,key)
            self.assertEqual(p.returncode,0,p.stderr)
            manifest=json.loads((base/'release'/'publication.json').read_text())
            self.assertEqual(manifest['status'],'hold')
            self.assertFalse(manifest['changed'])
            raw=(base/'release'/'state.tar.gz.enc').read_bytes()
            aad=b'DNSAI1:state:'; start=len(aad)
            decrypted=AESGCM(key).decrypt(raw[start:start+12],raw[start+12:],aad)
            import io
            with tarfile.open(fileobj=io.BytesIO(decrypted),mode='r:gz') as archive:
                self.assertIn(b'8.8.8.8 example.com',archive.extractfile('previous/hosts').read())
                self.assertEqual(archive.extractfile('backup/hosts').read(),b'8.8.8.8 example.com\n')
                self.assertTrue(all(x.name.split('/')[0] in ('previous','config','backup') for x in archive.getmembers()))
            self.assertFalse((r/'next-state.tar.gz').exists())
            self.assertFalse(any(x.name in ('health.json','resilience.json','personal.hosts') for x in (base/'release').rglob('*')))

    def test_hold_refuses_changed_payload(self):
        with tempfile.TemporaryDirectory() as d:
            base=Path(d); r,stub=self.stage_fixture(base,changed=True)
            result=self.execute(base,r,stub,os.urandom(32))
            self.assertNotEqual(result.returncode,0)
            self.assertIn('HOLD changed payload',result.stderr)
            self.assertFalse((base/'release').exists())

    def test_publish_keeps_previous_distinct_backup(self):
        with tempfile.TemporaryDirectory() as d:
            base=Path(d); r,stub=self.stage_fixture(base,changed=True,status='publish'); key=os.urandom(32)
            result=self.execute(base,r,stub,key)
            self.assertEqual(result.returncode,0,result.stderr)
            manifest=json.loads((base/'release'/'publication.json').read_text())
            self.assertTrue(manifest['changed'])
            self.assertEqual((r/'next-state'/'backup'/'hosts').read_text(),'8.8.8.8 example.com\n')
            self.assertIn('1.1.1.1 example.com',(r/'next-state'/'previous'/'hosts').read_text())

if __name__=='__main__': unittest.main()
