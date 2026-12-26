import sys
import unittest
from datetime import datetime
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))
from workflow_schedule import build_timeline, validate_timeline

def stamp(value):
    return datetime.fromisoformat('2026-12-26T'+value+'+00:00')
def run(id, created, started, status='completed', conclusion='success', event='schedule'):
    return {'id':id,'run_attempt':1,'event':event,'created_at':stamp(created).isoformat(),
            'run_started_at':stamp(started).isoformat() if started else None,'updated_at':stamp('08:00:00').isoformat(),
            'status':status,'conclusion':conclusion}

class WorkflowTimelineTests(unittest.TestCase):
    def test_actual_late_missing_and_manual(self):
        timeline=build_timeline([run(11,'01:45:00','01:50:00'),run(12,'07:30:00','07:31:00'),
                                 run(13,'08:00:00','08:00:00',event='workflow_dispatch')],
                                stamp('09:00:00'),days=1)
        slots={s['scheduled_at'][11:16]:s for s in timeline['slots'] if s['scheduled_at'][:10]=='2026-12-26'}
        self.assertEqual(slots['01:00']['delay_seconds'],3000)
        self.assertEqual(slots['04:00']['status'],'missed')
        self.assertEqual(slots['05:15']['status'],'missed')
        self.assertEqual(slots['07:00']['status'],'completed')
        self.assertEqual(slots['10:00']['status'],'pending')
        self.assertEqual(timeline['manual'][0]['run_id'],'13-1')
        validate_timeline(timeline)
    def test_current_run_is_not_completed(self):
        timeline=build_timeline([run(42,'07:20:00','07:21:00','in_progress',None)],stamp('08:00:00'),days=1)
        self.assertEqual(next(s for s in timeline['slots'] if s.get('run_id')=='42-1')['status'],'in_progress')
    def test_unknown_does_not_invent_misses(self):
        timeline=build_timeline(None,stamp('08:00:00'),days=1)
        self.assertEqual(timeline['status'],'unavailable')
        self.assertEqual(timeline['slots'],[])
        validate_timeline(timeline)
    def test_explicit_daily_cron_matches_even_when_late(self):
        timeline=build_timeline([run(42,'07:20:00','07:21:00','in_progress',None)],stamp('08:00:00'),days=1,
                                current_id='42-1',current_cron='15 5 * * *')
        self.assertEqual(next(s for s in timeline['slots'] if s.get('run_id')=='42-1')['scheduled_at'][11:16],'05:15')
    def test_retain_exact_cron_mapping_in_next_cycle(self):
        previous=build_timeline([run(42,'07:20:00','07:21:00','in_progress',None)],stamp('08:00:00'),days=1,current_id='42-1',current_cron='15 5 * * *')
        timeline=build_timeline([run(42,'07:20:00','07:21:00')],stamp('09:00:00'),days=1,prior=previous)
        slot=next(s for s in timeline['slots'] if s.get('run_id')=='42-1')
        self.assertEqual(slot['scheduled_at'][11:16],'05:15')
        self.assertEqual(slot['status'],'completed')
        self.assertEqual(slot['match'],'event')
    def test_no_slots_before_autonomous_schedule_was_enabled(self):
        timeline=build_timeline([],stamp('09:00:00'),days=7)
        self.assertEqual(timeline['slots'][0]['scheduled_at'],'2026-12-22T22:00:00+00:00')
    def test_reject_injected_private_fields(self):
        timeline=build_timeline([],stamp('08:00:00'),days=1)
        timeline['slots'][0]['ip']='secret'
        with self.assertRaises(ValueError): validate_timeline(timeline)
