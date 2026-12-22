import hashlib
import io
import json
import os
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))
from qualification import qualified_projection, read_policy, CONTINUITY
from apply_qualification import apply
from validate_public_release import validate
from verify_restored_state import verify
from test_stage_public import StageTests

class QualificationTests(unittest.TestCase):
    def test_strict_positive_intersection(self):
        payload={'hosts':'1.1.1.1 example.org\n8.8.8.8 example.org\n1.0.0.1 example.net\n'}
        result,working,candidates=qualified_projection(payload,{('1.1.1.1','example.org'),('8.8.4.4','example.org')})
        self.assertEqual(len(candidates),3)
        self.assertEqual(working,{('1.1.1.1','example.org')})
        self.assertEqual(result['hosts'],'1.1.1.1 example.org\n')
        self.assertEqual(result['adguard.txt'],'||example.org^$dnsrewrite=NOERROR;A;1.1.1.1\n')
        with self.assertRaises(ValueError): qualified_projection(payload,set())

    def test_encrypted_state_unchanged_and_restore_continuity(self):
        with tempfile.TemporaryDirectory() as d:
            base=Path(d); h=StageTests(); runtime,engine=h.stage_fixture(base,changed=True,status='publish')
            # Add a second candidate; retain only the positive one.
            (runtime/'generated/hosts').write_text('1.1.1.1 example.com\n8.8.8.8 example.com\n')
            (runtime/'generated/adguard.txt').write_text('||example.com^$dnsrewrite=NOERROR;A;1.1.1.1\n||example.com^$dnsrewrite=NOERROR;A;8.8.8.8\n')
            dec=runtime/'generated/decision.json'; obj=json.loads(dec.read_text());obj['published_pairs']=2;dec.write_text(json.dumps(obj))
            prev=runtime/'public-preview/monitoring/latest.json'; obj=json.loads(prev.read_text());obj['counts']['published_pairs']=2;prev.write_text(json.dumps(obj))
            key=os.urandom(32);res=h.execute(base,runtime,engine,key);self.assertEqual(res.returncode,0,res.stderr)
            release=base/'release'
            policy=base/'policy.txt';policy.write_text('1.1.1.1 example.com\n')
            services=base/'services.json';services.write_text('{"services":[]}')
            state=(release/'state.tar.gz.enc').read_bytes()
            # Synthetic prior: supply history and full previous client list.
            prior=base/'prior';(prior/'lists').mkdir(parents=True);(prior/'monitoring').mkdir();(prior/'lists/hosts').write_text('1.1.1.1 example.com\n8.8.8.8 example.com\n');(prior/'monitoring/history.json').write_text('[]')
            metrics=apply(release,policy,services,prior)
            self.assertEqual(metrics['working_pairs'],1);self.assertEqual(metrics['excluded_pairs'],1)
            self.assertEqual(state,(release/'state.tar.gz.enc').read_bytes())
            self.assertTrue((release/CONTINUITY).exists())
            self.assertIn('1.1.1.1 example.com',(release/'lists/hosts').read_text());self.assertNotIn('8.8.8.8 example.com',(release/'lists/hosts').read_text())
            aad=b'DNSAI1:state:';plain=AESGCM(key).decrypt(state[len(aad):len(aad)+12],state[len(aad)+12:],aad)
            restored=base/'restored'
            with tarfile.open(fileobj=io.BytesIO(plain),mode='r:gz') as archive: archive.extractall(restored,filter='data')
            self.assertIn('8.8.8.8 example.com',(restored/'previous/hosts').read_text())
            verify(restored,release)

if __name__=='__main__': unittest.main()
