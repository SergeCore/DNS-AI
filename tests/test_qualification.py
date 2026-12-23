import hashlib
import io
import json
import os
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch
from pathlib import Path
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))
from qualification import qualified_projection, read_policy, CONTINUITY, project_dashboard, render_status, render_client_coverage
from cycle_metrics import render_history, render_audit
from observatory import add_observatory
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

    def test_admission_not_fresh_measurement_and_legacy_history_repair(self):
        now='2026-12-23T01:52:36+00:00'
        rows=[{'time':'2026-12-22T20:30:18+00:00','records':1,'quarantined':2,
               'checked_pairs':1,'successful_pairs':1,'stale_pairs':0}]
        engine_history=[{'name':'Другие сервисы','total':2,'ok':0,'single':0,'repeated':1,'unknown':1,'stale':0,'success_percent':0,'coverage_percent':50}]
        metrics={'time':now,'publication':'publish','counts':{'quarantined_new':0},'pair_history':engine_history,
                 'existing_audit':{'sampled':2,'tls_ok':1,'tls_failed':1}}
        working={('1.1.1.1','foo.githubcopilot.com')}; candidates=working|{('8.8.8.8','meta.ai')}
        project_dashboard(metrics,working,candidates,{'services':[]},rows,now)
        self.assertEqual(metrics['pair_history'],engine_history)
        self.assertEqual(metrics['history'][0]['excluded_pairs'],2)
        self.assertNotIn('quarantined',metrics['history'][0]);self.assertNotIn('checked_pairs',metrics['history'][-1])
        self.assertEqual(metrics['history'][-1]['tls_sampled'],2);self.assertEqual(metrics['history'][-1]['tls_ok'],1)
        self.assertEqual(metrics['client_coverage'][-1]['name'],'Другие сервисы')
        self.assertEqual(sum(r['candidate_pairs'] for r in metrics['client_coverage']),2)
        self.assertEqual(sum(r['published_pairs'] for r in metrics['client_coverage']),1)
        self.assertIn('исторический замер TLS',render_status(metrics))
        self.assertNotIn('100%',render_client_coverage(metrics))
        self.assertIn('фактические выборки',render_history(metrics))

    def test_no_query_cycle_preserves_real_provider_evidence_and_regression(self):
        previous={'time':'2026-12-22T20:30:18+00:00','qualification':{'candidate_pairs':2},
                  'existing_audit':{'sampled':2,'tls_ok':2,'tls_failed':0},
                  'ip_audit_summary':{'total':1},
                  'providers':{'virustotal':{'checked_current':1,'requests':1,'alerts_current':0,'errors':0}}}
        m={'time':'2026-12-23T01:52:36+00:00','publication':'publish','counts':{'published_domains':1,'quarantined_new':0},
           'qualification':{'candidate_pairs':3,'working_pairs':1,'excluded_pairs':2,'candidate_domains':2,'uncovered_domains':1},
           'existing_audit':{'sampled':2,'tls_ok':1,'tls_failed':1},'providers':{'virustotal':{'checked_current':0,'requests':0}},
           'ip_audit_summary':{'total':1,'current_full':0,'current_partial':0,'current_unchecked':1},'history':[{'time':'2026-12-23T01:52:36+00:00','records':1}],
           'qualification_observed_at':'2026-12-22T21:24:00+00:00'}
        add_observatory(m,previous,{('1.1.1.1','a.example')},{('8.8.8.8','b.example')})
        self.assertEqual((m['comparison']['added_pairs'],m['comparison']['removed_pairs']),(1,1))
        self.assertEqual(m['comparison']['previous_tls_ok'],2)
        self.assertEqual(m['last_provider_audit']['virustotal']['time'],previous['time'])
        self.assertEqual(m['last_provider_audit']['virustotal']['checked'],1)
        self.assertEqual(m['history'][-1]['security_unchecked'],1)
        image=render_audit(m,'reputation');self.assertIn('Не запрашивался',image);self.assertIn('1 / 1 IP',image)
        self.assertIn('Репутация IP · фактические циклы',render_history(m))

    def test_new_mapping_without_fresh_audit_not_published(self):
        with tempfile.TemporaryDirectory() as d:
            base=Path(d); h=StageTests(); runtime,engine=h.stage_fixture(base,changed=True,status='publish')
            (runtime/'generated/hosts').write_text('1.1.1.1 example.com\n8.8.8.8 example.com\n')
            (runtime/'generated/adguard.txt').write_text('||example.com^$dnsrewrite=NOERROR;A;1.1.1.1\n||example.com^$dnsrewrite=NOERROR;A;8.8.8.8\n')
            dec=runtime/'generated/decision.json';obj=json.loads(dec.read_text());obj['published_pairs']=2;dec.write_text(json.dumps(obj))
            prev=runtime/'public-preview/monitoring/latest.json';obj=json.loads(prev.read_text());obj['counts']['published_pairs']=2;obj.update(pair_history=[],providers={},lifecycle_counts={});prev.write_text(json.dumps(obj))
            res=h.execute(base,runtime,engine,os.urandom(32));self.assertEqual(res.returncode,0,res.stderr)
            root=base/'release';policy=base/'policy.txt';policy.write_text('1.1.1.1 example.com\n8.8.8.8 example.com\n')
            services=base/'services.json';services.write_text('{"services":[]}')
            prior=base/'prior';(prior/'lists').mkdir(parents=True);(prior/'monitoring').mkdir();(prior/'lists/hosts').write_text('1.1.1.1 example.com\n');(prior/'monitoring/history.json').write_text('[]')
            measured={'started_at':'2026-12-22T21:24:00+00:00','finished_at':'2026-12-22T21:25:00+00:00'}
            for group,total,ok,failure in (('published',2,1,1),('excluded',0,0,0)):
                measured.update({group+'_'+k:v for k,v in dict(total=total,selected=total,checked=total,ok=ok,failed=failure,certificate=failure,timeout=0,network=0,cursor=0).items()})
            with patch('apply_qualification.audit_client_tls',return_value=(measured,{('1.1.1.1','example.com')})):
                result=apply(root,policy,services,prior,True)
            self.assertEqual(result['working_pairs'],1)
            metrics=json.loads((root/'monitoring/latest.json').read_text());self.assertEqual(metrics['client_tls_audit']['deferred_additions'],1)
            self.assertNotIn('8.8.8.8 example.com',(root/'lists/hosts').read_text())
            validate(root,json.loads((root/'publication.json').read_text())['run_id'],policy,True)

    def test_encrypted_state_unchanged_and_restore_continuity(self):
        with tempfile.TemporaryDirectory() as d:
            base=Path(d); h=StageTests(); runtime,engine=h.stage_fixture(base,changed=True,status='publish')
            # Add a second candidate; retain only the positive one.
            (runtime/'generated/hosts').write_text('1.1.1.1 example.com\n8.8.8.8 example.com\n')
            (runtime/'generated/adguard.txt').write_text('||example.com^$dnsrewrite=NOERROR;A;1.1.1.1\n||example.com^$dnsrewrite=NOERROR;A;8.8.8.8\n')
            dec=runtime/'generated/decision.json'; obj=json.loads(dec.read_text());obj['published_pairs']=2;dec.write_text(json.dumps(obj))
            prev=runtime/'public-preview/monitoring/latest.json'; obj=json.loads(prev.read_text());obj['counts']['published_pairs']=2;obj.update(pair_history=[],providers={},lifecycle_counts={});prev.write_text(json.dumps(obj))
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
            validate(release, json.loads((release/"publication.json").read_text())["run_id"], policy, True)

if __name__=='__main__': unittest.main()
