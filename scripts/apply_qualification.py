#!/usr/bin/env python3
"""Project an already validated engine release to the qualified client feed.
Preserve private encrypted engine state and its original hashes independently.
"""
import argparse
import hashlib
import json
import os
from datetime import datetime, timezone, timedelta
from pathlib import Path
from dashboard_readme import render_readme
from observatory import add_observatory
from client_tls_audit import audit as audit_client_tls
from coverage_layout import render_coverage
from cycle_metrics import render_audit, render_history
from security_audit import summarize as summarize_security
from workflow_schedule import collect as collect_workflow
from qualification import (CONTINUITY, parse_pairs, read_policy, qualified_projection, render_payload,
                           project_dashboard, render_status, render_client_coverage, sha)

def read(path): return json.loads(path.read_text(encoding='utf-8'))
def put(path,data): path.write_text(json.dumps(data,ensure_ascii=False,sort_keys=True,indent=2)+'\n',encoding='utf-8')

def recover_history(rows, recovered):
    # Genuine public snapshots lost to the former 90-row rolling cap.
    # Keep the newer authoritative row on any overlap; no invented metrics.
    combined={row['time']:row for row in rows}
    for entry in recovered:
        row=entry['row']
        combined.setdefault(row['time'],row)
    return sorted(combined.values(),key=lambda row:datetime.fromisoformat(row['time'].replace('Z','+00:00')))

def apply(root, policy, services, prior, audit_client=False, security_state=None, history_recovery=None):
    m=read(root/'publication.json')
    if (root/CONTINUITY).exists(): raise ValueError('Already projected release')
    for name in ('hosts','adguard.txt'):
        if sha(root/'lists'/name)!=m['files']['lists/'+name]:
            raise ValueError('Engine feed hash mismatch')
    engine={k:m[k] for k in ('run_id','status','pairs','domains','revision')}
    engine['files']={name:m['files']['lists/'+name] for name in ('hosts','adguard.txt')}
    raw={name:(root/'lists'/name).read_text(encoding='ascii') for name in ('hosts','adguard.txt')}
    payload, working, candidates=qualified_projection(raw,read_policy(policy))
    if len(candidates)!=m['pairs'] or len({d for _,d in candidates})!=m['domains']:
        raise ValueError('Candidate count mismatch')
    previous=parse_pairs((prior/'lists/hosts').read_text(encoding='ascii')) if prior and (prior/'lists/hosts').is_file() else candidates
    now=datetime.now(timezone.utc)
    metric=read(root/'monitoring/latest.json')
    prev_history=read(prior/'monitoring/history.json') if prior and (prior/'monitoring/history.json').is_file() else metric['history']
    if history_recovery is not None:
        prev_history=recover_history(prev_history,read(history_recovery))
    prev_metric=read(prior/'monitoring/latest.json') if prior and (prior/'monitoring/latest.json').is_file() else {}
    result=None
    if audit_client:
        # Prior regional qualification remains mandatory. A mapping not already
        # in the client feed additionally needs a fresh verified runner handshake.
        # Existing regional entries are not retired by an isolated runner failure.
        result,successful=audit_client_tls(working,candidates,prev_metric.get('client_tls_audit'),return_successes=True)
        verified_working=working & (previous | successful)
        result['deferred_additions']=len(working-verified_working)
        print('Client TLS audit:',result['published_checked'],'of',result['published_total'],'eligible checked;',result['published_ok'],'verified;',result['excluded_checked'],'reserve checked;',result['deferred_additions'],'new mappings deferred')
        if not verified_working:raise ValueError('No positively qualified mappings after fresh admission gate')
        working=verified_working;payload=render_payload(working)
        now=datetime.now(timezone.utc)
    changed=working!=previous
    project_dashboard(metric,working,candidates,read(services),prev_history,now.isoformat())
    if security_state is not None:
        if security_state.is_file():
            metric["security_audit"]=summarize_security(read(security_state),{ip for ip,_ in working})
        elif "security_audit" in metric:
            raise ValueError("Missing security audit ledger")
    add_observatory(metric,prev_metric,working,previous)
    if result is not None:
        metric['client_tls_audit']=result
        metric['history'][-1].update(client_checked=result['published_checked'],client_ok=result['published_ok'],
                                     client_failed=result['published_failed'],client_excluded_checked=result['excluded_checked'],
                                     client_excluded_ok=result['excluded_ok'],client_excluded_failed=result['excluded_failed'])
    started=os.environ.get('DNS_AI_CYCLE_STARTED_AT')
    trigger=os.environ.get('GITHUB_EVENT_NAME')
    if started and trigger in ('schedule','workflow_dispatch','push'):
        metric['cycle']={'started_at':started,'prepared_at':now.isoformat(),'trigger':trigger,'run_id':m['run_id']}
        metric['workflow_schedule']=collect_workflow(os.environ.get('GH_TOKEN'),current_id=m['run_id'],current_cron=os.environ.get('DNS_AI_SCHEDULE_CRON'),prior=prev_metric.get('workflow_schedule'))
    # A HOLD from the engine still prevents changing its source state.
    # An explicit admission-policy removal is a client publication decision.
    status='publish' if changed else m['status']
    metric['publication']=status
    rev=hashlib.sha256(('\n'.join(sorted(ip+' '+d for ip,d in working))+'\n').encode('ascii')).hexdigest()[:16]
    m.update(status=status,changed=changed,domains=len({d for _,d in working}),pairs=len(working),revision=rev)
    replacements={'Content revision':rev,'Status':status.upper(),'Domains':str(m['domains']),
                  'DNS records':str(m['pairs']),'Unique IPs':str(len({ip for ip,_ in working}))}
    if changed: replacements['Last DNS change']=now.astimezone(timezone(timedelta(hours=3))).strftime('%d.%m.%Y %H:%M:%S')+' (UTC+3)'
    for name,prefix in (('hosts','#'),('adguard.txt','!')):
        lines=[]
        for line in raw[name].splitlines():
            if not line.startswith(prefix): continue
            key,sep,_=line[2:].partition(': ')
            lines.append(prefix+' '+key+': '+replacements[key] if sep and key in replacements else line)
        (root/'lists'/name).write_text('\n'.join(lines)+'\n\n'+payload[name],encoding='ascii')
    put(root/CONTINUITY,engine)
    put(root/'monitoring/latest.json',metric);put(root/'monitoring/history.json',metric['history'])
    (root/'monitoring/status.svg').write_text(render_status(metric),encoding='utf-8')
    (root/'monitoring/history.svg').write_text(render_history(metric),encoding='utf-8')
    for name in ('coverage','hero'):
        (root/'monitoring'/f'{name}.svg').write_text(render_client_coverage(metric),encoding='utf-8')
    for name in ('reputation','registry'):
        (root/'monitoring'/f'{name}.svg').write_text(render_audit(metric,name),encoding='utf-8')
    (root/'README.md').write_text(render_readme(metric),encoding='utf-8')
    # Explicit file inventory; never include unknown files, .git, or raw source data.
    m['files'][CONTINUITY]=sha(root/CONTINUITY)
    m['files']={name:sha(root/name) for name in m['files']}
    put(root/'publication.json',m)
    return metric['qualification']

if __name__=='__main__':
    p=argparse.ArgumentParser()
    p.add_argument('--root',type=Path,required=True)
    p.add_argument('--policy',type=Path,required=True)
    p.add_argument('--services',type=Path,required=True)
    p.add_argument('--prior-public',type=Path)
    p.add_argument('--security-state',type=Path)
    p.add_argument('--history-recovery',type=Path)
    p.add_argument('--audit-client',action='store_true',help='Bounded public pair TLS diagnostics (observation only)')
    a=p.parse_args()
    print(apply(a.root,a.policy,a.services,a.prior_public,a.audit_client,a.security_state,a.history_recovery))
