import sys
import unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))
from cycle_metrics import reconcile_history, add_current_audit, extend_history, render_audit, render_history, registry_freshness

TIME='2026-12-22T20:00:00+00:00'


class CycleMetricsTests(unittest.TestCase):
    def test_partition_preserves_history_and_other_last(self):
        pairs={('1.1.1.1','api.individual.githubcopilot.com'),('1.1.1.2','meta.ai'),
               ('1.1.1.3','example.com')}
        row={'name':'Другие сервисы','total':3,'ok':1,'single':1,'repeated':0,'unknown':1,'stale':0,
             'success_percent':50,'coverage_percent':67}
        observations={'api.individual.githubcopilot.com|1.1.1.1':
                      {'consecutive_unverified':1,'last_unverified':TIME},
                      'meta.ai|1.1.1.2':{'consecutive_unverified':0,'last_verified':TIME}}
        out=reconcile_history({'time':TIME,'pair_history':[row]},pairs,{'pairs':observations})
        self.assertEqual([r['name'] for r in out],['GitHub Copilot / Visual Studio','Meta AI / Muse','Другие сервисы'])
        self.assertEqual([r['total'] for r in out],[1,1,1])
        self.assertEqual([r['ok'] for r in out],[0,1,0])
        self.assertEqual(out[-1]['unknown'],1)
        self.assertRaises(ValueError,reconcile_history,{'time':TIME,'pair_history':[dict(row,ok=0,unknown=2)]},pairs,{'pairs':observations})

    def test_partial_provider_evidence_not_masked_by_stale_full_audit(self):
        metrics={'ip_audit_summary':{'total':2,'fresh':0,'stale':2},
                 'providers':{p:{'requests':2,'errors':0} for p in ('abuseipdb','virustotal','threatfox')}}
        registry={'addresses':[{'ip':'1.1.1.1'},{'ip':'1.1.1.2'}]}
        report={'diagnostics':{'checked_ips':{'abuseipdb':['1.1.1.1','1.1.1.2'],
                                              'virustotal':[], 'threatfox':['1.1.1.1']}}}
        add_current_audit(metrics,registry,report)
        self.assertEqual(metrics['providers']['abuseipdb']['checked_current'],2)
        self.assertEqual(metrics['providers']['virustotal']['checked_current'],0)
        self.assertEqual(metrics['ip_audit_summary']['current_partial'],2)
        self.assertEqual(metrics['ip_audit_summary']['fresh'],0)
        image=render_audit(metrics,'reputation')
        self.assertNotIn('1.1.1.',image)
        self.assertIn('VirusTotal',image)
        self.assertIn('Частично: 2',render_audit(metrics,'registry'))

    def test_freshness_measured_after_registry_enriched_not_dns_decision(self):
        providers=['abuseipdb','virustotal','threatfox']
        rows=[{'checked_at':'2026-12-22T20:01:00+00:00','providers_checked':providers,
               'security':'no_correlated_signals'},
              {'checked_at':'2026-12-20T20:00:00+00:00','providers_checked':providers,
               'security':'no_correlated_signals'},
              {'checked_at':'2026-12-22T20:01:00+00:00','providers_checked':['abuseipdb'],
               'security':'incomplete'},
              {'checked_at':'2026-12-22T20:10:00+00:00','providers_checked':providers,
               'security':'no_correlated_signals'}]
        result=registry_freshness(rows,'2026-12-22T20:02:00+00:00')
        self.assertEqual(result,{'fresh':1,'stale':1,'partial':1,'unknown':1,'flagged':0,'fresh_percent':25})
        self.assertEqual(registry_freshness(rows[:1],TIME)['fresh'],0)

    def test_history_carries_aggregate_without_overwriting_private_fields(self):
        before='2026-12-22T17:00:00+00:00'
        metrics={'time':TIME,'history':[{'time':before,'records':3},{'time':TIME,'records':3}],
                 'pair_history':[{'total':3,'unknown':1,'ok':1,'stale':1}]}
        previous=[dict(time=before,records=3,checked_pairs=2,successful_pairs=1,stale_pairs=0)]
        result=extend_history(metrics,previous,[dict(time=before,records=3,private='kept'),dict(time=TIME,records=3)])
        self.assertEqual(metrics['history'][0]['checked_pairs'],2)
        self.assertEqual(metrics['history'][1]['stale_pairs'],1)
        self.assertEqual(result[0]['private'],'kept')
        self.assertNotIn('private',render_history(metrics))
