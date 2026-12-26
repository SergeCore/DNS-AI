import sys
import unittest
from pathlib import Path
from xml.etree import ElementTree as ET

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))
from cycle_metrics import render_history
from qualification import project_dashboard

SVG='{http://www.w3.org/2000/svg}'
def document(rows, **kwargs):
    return ET.fromstring(render_history({'qualification_observed_at':'2026-12-22T00:00:00+00:00',
                                         'history':rows, **kwargs}))

def series(svg,color,tag):
    attr='stroke' if tag=='polyline' else 'fill'
    return [x for x in svg.iter(SVG+tag) if x.get(attr)==color]

class HistoryTimelineTests(unittest.TestCase):
    def setUp(self):
        self.rows=[
            {'time':'2026-12-22T01:00:00+00:00','records':5,'tls_sampled':5,'tls_ok':5,'tls_failed':0},
            {'time':'2026-12-22T02:00:00+00:00','records':4},
            {'time':'2026-12-22T04:00:00+00:00','records':3,'tls_sampled':5,'tls_ok':4,'tls_failed':1},
        ]

    def test_irregular_intervals_have_proportional_spacing(self):
        svg=document(self.rows)
        line=series(svg,'#5ed5bc','polyline')[0]
        x=[float(point.split(',')[0]) for point in line.get('points').split()]
        self.assertAlmostEqual(x[2]-x[1],2*(x[1]-x[0]),places=1)

    def test_missing_tls_sample_is_not_joined(self):
        svg=document(self.rows)
        self.assertFalse(series(svg,'#99b3ce','polyline'))
        self.assertFalse(series(svg,'#f59e9e','polyline'))
        self.assertEqual(len(series(svg,'#f59e9e','circle')),2)

    def test_missing_scheduled_run_is_not_joined(self):
        rows=[self.rows[0],dict(self.rows[2],time='2026-12-22T07:00:00+00:00')]
        svg=document(rows)
        self.assertFalse(series(svg,'#5ed5bc','polyline'))

    def test_timeline_separates_plan_start_and_completion(self):
        schedule={'observed_at':'2026-12-22T08:00:00+00:00','status':'available','matching':'inferred',
                  'slots':[
                    {'scheduled_at':'2026-12-22T01:00:00+00:00','started_at':'2026-12-22T02:00:00+00:00',
                     'completed_at':'2026-12-22T02:12:00+00:00','status':'completed','delay_seconds':3600},
                    {'scheduled_at':'2026-12-22T04:00:00+00:00','status':'missed'},
                    {'scheduled_at':'2026-12-22T07:00:00+00:00','started_at':'2026-12-22T07:05:00+00:00','status':'in_progress'}],
                  'manual':[]}
        text=' '.join(x.text or '' for x in document(self.rows,workflow_schedule=schedule).iter(SVG+'text'))
        for label in ('План','Старт','Завершение','Без сопоставленного старта: 1','Задержаны: 1'):
            self.assertIn(label,text)

    def test_projection_preserves_the_full_prior_window(self):
        from datetime import datetime, timedelta, timezone
        start=datetime(2026,12,22,tzinfo=timezone.utc)
        old=[{'time':(start+timedelta(hours=i)).isoformat(),'records':1} for i in range(90)]
        now=(start+timedelta(hours=90)).isoformat()
        metrics={'time':now,'counts':{}}
        pairs={('1.1.1.1','example.com')}
        project_dashboard(metrics,pairs,pairs,{'services':[]},old,now)
        self.assertEqual(len(metrics['history']),91)
        self.assertEqual(metrics['history'][:-1],old)
        self.assertIn('Последние 90 из 91 замеров',render_history(metrics))

    def test_security_signals_plot_does_not_turn_missing_evidence_into_zero(self):
        rows=[dict(self.rows[0],security_signals_current=1,security_signals_active=2,security_signals_historical=3),
              self.rows[1],
              dict(self.rows[2],security_signals_current=0,security_signals_active=1,security_signals_historical=3)]
        svg=document(rows)
        self.assertIn('сигналы источников',' '.join(el.text or '' for el in svg.iter(SVG+'text')))
        # Red has 2 TLS and 2 security points; absent middle result is not zero.
        self.assertEqual(len(series(svg,'#f59e9e','circle')),4)
        self.assertFalse(series(svg,'#f59e9e','polyline'))

    def test_unavailable_schedule_does_not_claim_missing_runs(self):
        schedule={'observed_at':'2026-12-22T08:00:00+00:00','status':'unavailable','matching':'inferred','slots':[],'manual':[]}
        text=' '.join(x.text or '' for x in document(self.rows,workflow_schedule=schedule).iter(SVG+'text'))
        self.assertIn('Телеметрия GitHub Actions недоступна',text)
        self.assertNotIn('Без сопоставленного старта: 0',text)



class HistoricalRecoveryTests(unittest.TestCase):
    def test_recover_original_points_once_without_replacing_current_values(self):
        import json
        from apply_qualification import recover_history
        seed=json.loads((Path(__file__).resolve().parents[1]/'docs/monitoring-history-recovered-2026-12-26.json').read_text())
        self.assertEqual(len(seed),12)
        row=dict(seed[0]['row'],records=406)
        merged=recover_history([row],seed)
        self.assertEqual(len(merged),12)
        self.assertEqual(merged[0],row)
        self.assertEqual(recover_history(merged,seed),merged)

if __name__=='__main__':unittest.main()
