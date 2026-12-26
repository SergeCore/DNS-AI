import sys
import unittest
from datetime import datetime, timezone, timedelta
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))
from security_audit import update, summarize, prioritize, PROVIDERS

A='8.8.8.8'; B='1.1.1.1'
T=datetime(2026,12,25,5,15,tzinfo=timezone.utc)

def reports(checked, requests=None, errors=None, signals=None, ripe=None):
    allnames=PROVIDERS[:3]
    return {'diagnostics':{'providers_enabled':list(allnames),'checked_ips':checked,
        'provider_requests':requests or {p:len(checked.get(p,[])) for p in allnames},
        'provider_errors_by_provider':errors or {},'provider_rate_limited':{}},
        'observations':[{'ip':ip,'source':source,'verdict':'malicious','observed_at':T.isoformat()} for source,ip in (signals or [])]}, {'results':ripe or []}

class SecurityTests(unittest.TestCase):
    def test_missed_daily_audit_is_recovered_without_retrying_every_cycle(self):
        from security_audit import should_request_full
        prior={'last_full_attempt':{'time':T.isoformat(),'total':1}}
        self.assertFalse(should_request_full(prior,T+timedelta(hours=3),False))
        self.assertTrue(should_request_full(prior,T+timedelta(hours=24),False))
        self.assertTrue(should_request_full(prior,T+timedelta(hours=3),True))

    def test_partial_does_not_replace_complete_and_history_is_distinct(self):
        rep, ripe=reports({p:[A,B] for p in PROVIDERS[:3]},signals=[('virustotal',A)],ripe=[{'ip':ip,'status':'observed','rpki_status':'valid'} for ip in (A,B)])
        s=update(None,{A,B},rep,ripe,T,True)
        self.assertEqual(summarize(s,{A})['last_full_audit'],{'time':T.isoformat(),'total':2})
        rep, ripe=reports({'abuseipdb':[A]})
        now=T+timedelta(hours=3)
        s=update(s,{A,B},rep,ripe,now,False)
        a=summarize(s,{A})
        self.assertEqual(a['last_full_audit']['time'],T.isoformat())
        self.assertEqual(a['sources']['abuseipdb']['last_success'],now.isoformat())
        self.assertEqual(a['sources']['virustotal']['last_success'],T.isoformat())
        self.assertEqual(a['sources']['virustotal']['checked_current'],0)
        self.assertEqual(a['sources']['virustotal']['signals_active'],1)
        rep,ripe=reports({'virustotal':[A]})
        s=update(s,{A,B},rep,ripe,now+timedelta(hours=1),False)
        a=summarize(s,{A})
        self.assertEqual(a['sources']['virustotal']['signals_active'],0)
        self.assertEqual(a['sources']['virustotal']['signals_historical'],1)

    def test_unconfirmed_not_clean_and_stale_after_freshness_window(self):
        rep,ripe=reports({'virustotal':[A]},requests={'virustotal':2})
        s=update(None,{A,B},rep,ripe,T,True)
        a=summarize(s,{A,B})
        self.assertEqual(a['sources']['virustotal']['unconfirmed'],1)
        self.assertEqual(a['sources']['virustotal']['never_checked'],1)
        self.assertEqual(a['sources']['virustotal']['status'],'partial')
        self.assertIsNone(a['last_full_audit']); self.assertIsNotNone(a['last_full_attempt'])
        rep,ripe=reports({})
        s=update(s,{A,B},rep,ripe,T+timedelta(hours=37),False)
        a=summarize(s,{A})['sources']['virustotal']
        self.assertEqual((a['fresh'],a['stale'],a['never_checked']),(0,1,1))

    def test_ripe_unknown_not_a_positive_or_negative_route_verdict(self):
        rep,ripe=reports({},ripe=[{'ip':A,'status':'observed','rpki_status':'unknown'}])
        a=summarize(update(None,{A,B},rep,ripe,T,True),{A})['sources']['ripestat']
        self.assertEqual((a['checked_current'],a['unknown_current'],a['unknown_fresh'],a['signals_current']),(1,1,1,0))

    def test_priority_does_not_change_membership_or_candidate_class(self):
        obj={'tracked_ips':[A,B],'discovered_ips':[],'validation_queue_ips':[]}
        self.assertEqual(prioritize(obj,{B})['tracked_ips'],[B,A])

    def test_public_summary_does_not_contain_addresses(self):
        import json
        rep,ripe=reports({'virustotal':[A]})
        payload=json.dumps(summarize(update(None,{A,B},rep,ripe,T,False),{A}))
        self.assertNotIn(A,payload);self.assertNotIn(B,payload)

    def test_daily_route_origin_refresh_prioritizes_published_and_stops_429(self):
        from ripe_monitor import supplement
        from urllib.error import HTTPError
        calls=[]
        def fetch(endpoint,params):
            calls.append((endpoint,params))
            if endpoint=='network-info':
                if params['resource']==B:
                    return {'asns':['13335'],'prefix':'1.1.1.0/24'}
                raise HTTPError('https://stat.ripe.net/',429,'limited',None,None)
            return {'status':'valid'}
        result=supplement({'results':[]},{A,B},{B},get=fetch,sleep=lambda _:None)
        self.assertEqual(calls[0][1]['resource'],B)
        self.assertEqual([x['status'] for x in result['results']],['observed','rate_limited'])
        rep,_=reports({})
        a=summarize(update(None,{A,B},rep,result,T,True),{B})['sources']['ripestat']
        self.assertEqual((a['requests'],a['checked_current'],a['rate_limited']),(2,1,1))

    def test_graphs_are_deterministic_xml_and_do_not_leak_addresses(self):
        from security_charts import render_security
        from xml.etree import ElementTree as ET
        rep, ripe=reports({'virustotal':[A]})
        a=summarize(update(None,{A,B},rep,ripe,T,True),{A})
        for name in ('reputation','registry'):
            svg=render_security(a,name)
            self.assertEqual(svg,render_security(a,name))
            self.assertNotIn(A,svg); self.assertNotIn(B,svg)
            self.assertTrue(ET.fromstring(svg).tag.endswith('svg'))

    def test_removed_ip_history_is_retained_privately_not_counted_as_active_inventory(self):
        rep, ripe=reports({'virustotal':[A,B]})
        s=update(None,{A,B},rep,ripe,T)
        rep,ripe=reports({})
        s=update(s,{A},rep,ripe,T+timedelta(days=1))
        self.assertIn(B,s['addresses'])
        a=summarize(s,{A})
        self.assertEqual(a['total'],1)
        self.assertEqual(a['sources']['virustotal']['fresh'],1)
