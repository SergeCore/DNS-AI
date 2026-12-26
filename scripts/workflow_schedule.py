"""Actual GitHub Actions timing evidence."""
import json
import re
from datetime import datetime, timedelta, timezone
from urllib.parse import urlencode
from urllib.request import Request, build_opener, HTTPRedirectHandler

HOURS=tuple((h,0) for h in range(1,24,3))
DAILY=(5,15)
POSITIONS=sorted((*HOURS,DAILY))
# Autonomous scheduling enabled by 4637735.
SCHEDULE_ENABLED_AT=datetime(2026,12,22,19,20,18,tzinfo=timezone.utc)
CONCLUSIONS={'success','failure','cancelled','timed_out','action_required','neutral','skipped','stale','startup_failure'}

def instant(value):
    dt=datetime.fromisoformat(value.replace('Z','+00:00'))
    if dt.tzinfo is None: raise ValueError('missing timestamp zone')
    return dt.astimezone(timezone.utc)

def iso(dt):
    return dt.astimezone(timezone.utc).isoformat(timespec='seconds')

def run_evidence(raw, now):
    if type(raw.get('id')) is not int or type(raw.get('run_attempt')) is not int:
        raise ValueError('invalid run identity')
    queued=instant(raw['created_at'])
    row={'run_id':f"{raw['id']}-{raw['run_attempt']}",'queued_at':iso(queued)}
    if raw.get('run_started_at') and raw.get('status') not in ('queued','requested','waiting','pending'):
        started=instant(raw['run_started_at'])
        if queued<=started<=now: row['started_at']=iso(started)
    status=raw.get('status')
    if status=='completed':
        end=instant(raw['updated_at'])
        conclusion=raw.get('conclusion')
        if conclusion not in CONCLUSIONS or not queued<=end<=now: raise ValueError('invalid finished run')
        row.update(status='completed' if conclusion=='success' else 'failed',completed_at=iso(end),conclusion=conclusion)
    else: row['status']='in_progress' if status=='in_progress' else 'pending'
    return row

def build_timeline(runs,now,days=7,current_id=None,current_cron=None,prior=None):
    now=instant(now.isoformat())
    result={'observed_at':iso(now),'status':'unavailable' if runs is None else 'available',
            'matching':'inferred','slots':[],'manual':[],'unmatched':[]}
    if runs is None: return result
    midnight=now.replace(hour=0,minute=0,second=0,microsecond=0)-timedelta(days=days-1)
    times=[midnight+timedelta(days=d,hours=h,minutes=m) for d in range(days) for h,m in POSITIONS]
    times=[t for t in times if t>=SCHEDULE_ENABLED_AT]
    slots=[{'scheduled_at':iso(t),'status':'pending'} for t in times]
    candidates=[]
    for raw in runs:
        queued=instant(raw['created_at'])
        if not midnight<=queued<=now: continue
        ev=run_evidence(raw,now)
        if raw.get('event')=='workflow_dispatch': result['manual'].append(ev)
        elif raw.get('event')=='schedule': candidates.append((ev,queued))
    # Historical REST runs do not expose cron strings. Only the current event
    # supplies an exact cron; older windows are explicitly inferred.
    exact={r['run_id']:instant(r['scheduled_at']) for r in (prior or {}).get('slots',[]) if r.get('match')=='event' and 'run_id' in r}
    candidates.sort(key=lambda item:(item[0]['run_id']!=current_id and item[0]['run_id'] not in exact,item[1]))
    for ev,queued in candidates:
        options=[i for i,t in enumerate(times) if t<=queued]
        event_match=False
        if ev['run_id'] in exact:
            options=[i for i in options if times[i]==exact[ev['run_id']]]
            event_match=True
        elif ev['run_id']==current_id and current_cron:
            event_match=True
            if current_cron=='15 5 * * *': options=[i for i in options if (times[i].hour,times[i].minute)==DAILY]
            elif current_cron=='0 1-23/3 * * *': options=[i for i in options if (times[i].hour,times[i].minute) in HOURS]
        if not options or 'run_id' in slots[options[-1]]:
            result['unmatched'].append(ev);continue
        i=options[-1]
        slots[i].update(ev,match='event' if event_match else 'inferred')
        if 'started_at' in ev: slots[i]['delay_seconds']=int((instant(ev['started_at'])-times[i]).total_seconds())
    for i,slot in enumerate(slots):
        after=times[i+1] if i+1<len(times) else midnight+timedelta(days=days,hours=1)
        if 'run_id' not in slot and after<=now: slot['status']='missed'
    result['slots']=slots
    for name in ('manual','unmatched'): result[name].sort(key=lambda row:row['queued_at'])
    validate_timeline(result)
    return result

def validate_timeline(data):
    def require(ok):
        if not ok: raise ValueError('invalid workflow timing evidence')
    require(type(data) is dict and set(data)=={'observed_at','status','matching','slots','manual','unmatched'})
    now=instant(data['observed_at'])
    require(data['status'] in ('available','unavailable') and data['matching']=='inferred')
    ids=set();last=None
    for section in ('slots','manual','unmatched'):
        rows=data[section]
        require(type(rows) is list and len(rows)<=100)
        if data['status']=='unavailable': require(not rows)
        for row in rows:
            require(type(row) is dict and set(row)<=set('scheduled_at status run_id queued_at started_at completed_at conclusion delay_seconds match'.split()))
            if section=='slots':
                scheduled=instant(row['scheduled_at'])
                require((last is None or scheduled>last) and (scheduled.hour,scheduled.minute) in POSITIONS and scheduled.second==0)
                last=scheduled
            else: require('scheduled_at' not in row and 'delay_seconds' not in row)
            if 'run_id' not in row:
                require(section=='slots' and set(row)=={'scheduled_at','status'} and row['status'] in ('pending','missed'))
                if row['status']=='missed': require(scheduled<now)
                continue
            require(type(row['run_id']) is str and re.fullmatch(r'[1-9][0-9]{0,19}-[1-9][0-9]{0,8}',row['run_id']) and row['run_id'] not in ids)
            ids.add(row['run_id'])
            queued=instant(row['queued_at']);require(queued<=now and row['status'] in ('completed','failed','in_progress','pending'))
            started=instant(row['started_at']) if 'started_at' in row else None
            if started: require(queued<=started<=now)
            if section=='slots':
                require(scheduled<=queued and row.get('match') in ('event','inferred'))
                if started: require(type(row.get('delay_seconds')) is int and row['delay_seconds']==int((started-scheduled).total_seconds()))
                else: require('delay_seconds' not in row)
            if row['status'] in ('completed','failed'):
                require(row.get('conclusion') in CONCLUSIONS and (row['conclusion']=='success')==(row['status']=='completed'))
                require((started or queued)<=instant(row['completed_at'])<=now)
            else: require('completed_at' not in row and 'conclusion' not in row)

class RejectRedirect(HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs): return None

def collect(token,now=None,current_id=None,current_cron=None,prior=None):
    now=now or datetime.now(timezone.utc)
    try:
        # Require a complete response; on error never invent missing runs.
        since=(now.replace(hour=0,minute=0,second=0,microsecond=0)-timedelta(days=6)).strftime('%Y-%m-%d')
        url='https://api.github.com/repos/SergeCore/DNS-AI/actions/workflows/production.yml/runs?'+urlencode({'per_page':100,'created':'>='+since,'branch':'main'})
        headers={'Accept':'application/vnd.github+json','User-Agent':'DNS-AI-observatory'}
        if token: headers['Authorization']='Bearer '+token
        with build_opener(RejectRedirect()).open(Request(url,headers=headers),timeout=15) as response:
            payload=json.loads(response.read(4_000_001))
        rows=payload['workflow_runs']
        if type(rows) is not list or payload['total_count']!=len(rows): raise ValueError('incomplete workflow history')
        return build_timeline(rows,datetime.now(timezone.utc),current_id=current_id,current_cron=current_cron,prior=prior)
    except (OSError,ValueError,TypeError,KeyError):
        return build_timeline(None,now)
