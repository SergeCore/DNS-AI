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
from coverage_layout import render_coverage
from cycle_metrics import render_audit, render_history
from qualification import (CONTINUITY, parse_pairs, read_policy, qualified_projection,
                           project_dashboard, render_status, render_client_coverage, sha)

def read(path): return json.loads(path.read_text(encoding='utf-8'))
def put(path,data): path.write_text(json.dumps(data,ensure_ascii=False,sort_keys=True,indent=2)+'\n',encoding='utf-8')

def apply(root, policy, services, prior):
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
    changed=working!=previous
    now=datetime.now(timezone.utc)
    metric=read(root/'monitoring/latest.json')
    prev_history=read(prior/'monitoring/history.json') if prior and (prior/'monitoring/history.json').is_file() else metric['history']
    project_dashboard(metric,working,candidates,read(services),prev_history,now.isoformat())
    prev_metric=read(prior/'monitoring/latest.json') if prior and (prior/'monitoring/latest.json').is_file() else {}
    add_observatory(metric,prev_metric,working,previous)
    started=os.environ.get('DNS_AI_CYCLE_STARTED_AT')
    trigger=os.environ.get('GITHUB_EVENT_NAME')
    if started and trigger in ('schedule','workflow_dispatch'):
        metric['cycle']={'started_at':started,'prepared_at':now.isoformat(),'trigger':trigger,'run_id':m['run_id']}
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
    a=p.parse_args()
    print(apply(a.root,a.policy,a.services,a.prior_public))
