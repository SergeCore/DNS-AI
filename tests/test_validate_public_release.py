"""Synthetic release-contract tests. No external service, key or private payload."""
import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import validate_public_release as gate

class PublicReleaseTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        for directory in ('lists','monitoring'):
            (self.root/directory).mkdir()
        self.run_id = '123-1'
        self.point = {'time':'2026-12-01T10:00:00+00:00','records':1,'quarantined':0}
        self.dashboard = {
            'time': self.point['time'], 'publication':'publish',
            'counts': {'published_pairs':1,'published_domains':1},
            'pair_history':[], 'history':[self.point], 'lifecycle_counts':{},
            'regions':{'russia':{'configured':False},'belarus':{'configured':False}},'providers':{}
        }
        self.put('monitoring/latest.json', self.dashboard)
        self.put('monitoring/history.json',[self.point])
        self.put('monitoring/candidate-rotation.json', {'observed_events':0,'candidate_transitions':0})
        for name,label in gate.SVG_LABELS.items():
            (self.root/f'monitoring/{name}.svg').write_text('<svg xmlns="http://www.w3.org/2000/svg" aria-label="'+label+'"><text>DNS-AI</text></svg>')
        (self.root/'monitoring/history.svg').write_text(gate.render_history(self.dashboard),encoding='utf-8')
        for name in ('reputation','registry'):
            (self.root/('monitoring/'+name+'.svg')).write_text(gate.render_audit(self.dashboard,name),encoding='utf-8')
        pairs = {('1.1.1.1','fixture.example')}
        for name in ('coverage.svg','hero.svg'):
            (self.root/'monitoring'/name).write_text(gate.render_coverage(self.dashboard['pair_history'], pairs),encoding='utf-8')
        (self.root/'README.md').write_text(gate.render_readme(self.dashboard),encoding='utf-8')
        (self.root/'lists/hosts').write_text('1.1.1.1 fixture.example\n')
        (self.root/'lists/adguard.txt').write_text('||fixture.example^$dnsrewrite=NOERROR;A;1.1.1.1\n')
        # Opaque envelope-shape fixture, not a key, valid GCM tag, or archive.
        (self.root/'state.tar.gz.enc').write_bytes(b'DNSAI1:state:'+bytes(40))
        self.seal()

    def put(self, name, data):
        (self.root/name).write_text(json.dumps(data))

    def seal(self):
        h = gate.file_sha(self.root/'state.tar.gz.enc')
        (self.root/'state.tar.gz.enc.sha256').write_text(h+'  state.tar.gz.enc\n')
        files = {f:gate.file_sha(self.root/f) for f in gate.FILES-{'publication.json'}}
        rev=hashlib.sha256(b'1.1.1.1 fixture.example\n').hexdigest()[:16]
        self.put('publication.json', {'files':files,'status':'publish','changed':False,'domains':1,'pairs':1,'revision':rev,'run_id':self.run_id})

    def check(self): gate.validate(self.root, self.run_id)

    def rejected(self):
        with self.assertRaises((ValueError,TypeError)):
            self.check()

    def test_valid(self):
        self.check()

    def test_optional_numbers_and_providers(self):
        self.dashboard['probe_budget']={'actual_requests':None}
        self.dashboard['providers']={'ripestat': {'rate_limited':None,'status':'not_configured'}}
        self.put('monitoring/latest.json', self.dashboard)
        self.seal()
        self.check()

    def test_unexpected_json_fields_even_when_rehashed(self):
        self.dashboard['ip_audit_summary']={'total':1,'rows':[]}
        self.put('monitoring/latest.json',self.dashboard)
        self.seal()
        self.rejected()

    def test_history_timestamp(self):
        point = dict(self.point,time='not-a-time')
        self.put('monitoring/history.json',[point])
        self.dashboard['history']=[point]
        self.put('monitoring/latest.json',self.dashboard)
        self.seal()
        self.rejected()

    def test_unexpected_entry(self):
        self.put('.extra', {})
        self.rejected()

    def test_symlink(self):
        (self.root/'other').symlink_to(self.root/'README.md')
        self.rejected()

    def test_run_identity(self):
        self.run_id='122-1'
        self.rejected()

    def test_manifest_digest(self):
        (self.root/'lists/hosts').write_text('changed')
        self.rejected()

    def test_plaintext_state_rehashed(self):
        (self.root/'state.tar.gz.enc').write_bytes(b'not an encrypted envelope')
        self.seal()
        self.rejected()

    def test_svg_limits(self):
        target=self.root/'monitoring/status.svg'
        original=target.read_text()
        for unexpected in ('<script/>','<!--extra-->','<text>Non-public detail</text>',
                           '<a href="https://example.invalid/"/>','<rect fill="url(https://example.invalid/)"/>'):
            with self.subTest(unexpected=unexpected):
                target.write_text(original.replace('</svg>',unexpected+'</svg>'))
                self.seal()
                self.rejected()

    def test_dashboard_summary_is_compact_and_bound_to_public_metrics(self):
        rendered=gate.render_readme(self.dashboard)
        self.assertIn('01.12.2026 13:00 (UTC+3)',rendered)
        self.assertIn('Домены: **1** · DNS-пары: **1** · IP: **—**',rendered)
        self.assertIn('Беларусь: нет доверенного замера',rendered)
        self.assertLess(rendered.index('[AdGuard]'),rendered.index('![Сводка]'))
        self.assertNotIn('published_pairs',rendered)
        (self.root/'README.md').write_text(rendered.replace('DNS-пары: **1**','DNS-пары: **100**'),encoding='utf-8')
        self.seal()
        self.rejected()

    def test_hold_dashboard_never_claims_publication(self):
        self.dashboard['publication']='hold'
        self.assertIn('Сохранён предыдущий список',gate.render_readme(self.dashboard))
        self.assertNotIn('Список проверен и опубликован',gate.render_readme(self.dashboard))

    def test_service_card_zero_and_counts_bound_to_feed(self):
        from service_scope_chart import service_counts
        sample = {('1.1.1.1','api.individual.githubcopilot.com'),('1.1.1.2','api.individual.githubcopilot.com'),
                  ('1.1.1.3','copilot.microsoft.com'),('1.1.1.4','api.meta.ai')}
        self.assertEqual([(x[1],x[2]) for x in service_counts(sample)],[(1,2),(1,1),(1,1)])
        (self.root/'monitoring/coverage.svg').write_text(gate.render_coverage([],sample),encoding='utf-8')
        self.seal()
        self.rejected()

    def test_unexpected_readme(self):
        f=self.root/'README.md'
        f.write_text(f.read_text()+'[extra](https://example.invalid/)\n')
        self.seal()
        self.rejected()

    def test_count_only_rotation(self):
        self.put('monitoring/candidate-rotation.json', {'observed_events':'two','candidate_transitions':0})
        self.seal()
        self.rejected()

    def test_unknown_feed_comment(self):
        f=self.root/'lists/hosts'
        f.write_text('# additional arbitrary text\n'+f.read_text())
        self.seal()
        self.rejected()

    def test_differing_public_feeds(self):
        (self.root/'lists/adguard.txt').write_text('||other.example^$dnsrewrite=NOERROR;A;1.1.1.1\n')
        self.seal()
        self.rejected()

    def test_duplicated_fields(self):
        (self.root/'monitoring/candidate-rotation.json').write_text('{"observed_events":0,"observed_events":1,"candidate_transitions":0}')
        self.seal()
        self.rejected()

if __name__ == '__main__':
    unittest.main()

