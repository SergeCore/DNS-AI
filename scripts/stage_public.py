#!/usr/bin/env python3
"""Publication transport only. The compiled engine owns all DNS decisions."""
import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import tarfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from dashboard_readme import render_readme
from security_audit import update as update_security, summarize as summarize_security, hosts_ips
from ripe_monitor import supplement
from coverage_layout import render_coverage
from cycle_metrics import reconcile_history, add_current_audit, render_audit, extend_history, render_history

CONFIG = ('domains.txt', 'ip-denylist.json', 'ip-reputation.json', 'personal.hosts', 'required-domains.txt', 'services.json')
STATE = ('hosts', 'adguard.txt', 'health.json', 'resilience.json', 'ip-waitlist.json', 'ip-registry.json', 'last-decision.json', 'candidate-rotation.json', 'history.json')
BACKUP = ('hosts', 'adguard.txt', 'health.json', 'last-decision.json')
DASHBOARD = ('hero.svg', 'status.svg', 'coverage.svg', 'history.svg', 'reputation.svg', 'registry.svg', 'latest.json', 'history.json')

def clean_payload(path, prefix):
    return '\n'.join(s for s in path.read_text(encoding='ascii').splitlines() if s.strip() and not s.startswith(prefix)) + '\n'

def rows(payload):
    return sorted(' '.join(s.split()) for s in payload.splitlines())

def human_time(value):
    if value == 'unknown': return value
    t = datetime.fromisoformat(value.replace('Z', '+00:00'))
    if t.tzinfo is None: raise ValueError('Naive timestamp')
    return t.astimezone(timezone(timedelta(hours=3))).strftime('%d.%m.%Y %H:%M:%S') + ' (UTC+3)'

def header(name, d, revision, ips):
    prefix, title, description = ('#', 'Hosts DNS Rules', 'Validated domain-to-IP mappings in standard hosts format.') if name == 'hosts' else ('!', 'AdGuard DNS Rules', 'Validated DNS rewrite rules for AdGuard-compatible filters.')
    lines = ['='*72, 'DNS-AI | '+title, 'Version: 2026.11', 'Content revision: '+revision, '='*72,
             'Description: '+description, 'Adaptive availability monitoring and IP reputation checks.', 'Availability may vary by network and region.', '',
             *[label+': '+human_time(d[key]) for label,key in (('Generated','generated_at'),('Last check','checked_at'),('Last successful check','last_successful_check'),('Last DNS change','last_dns_change'))], '',
             'Status: '+d['status'].upper(), 'Domains: '+str(d['published_domains']), 'DNS records: '+str(d['published_pairs']), 'Unique IPs: '+str(ips), 'Run ID: '+d['run_id']]
    if name == 'hosts': lines += ['', 'Windows: after updating the system hosts file, open Command Prompt', 'as administrator and run the following command to clear the DNS cache:', '    ipconfig /flushdns']
    return '\n'.join(prefix+(' '+line if line else '') for line in lines+['='*72])+'\n\n'

def read_json(path): return json.loads(path.read_text(encoding='utf-8'))

def stage(root, output, engine, key):
    prior, gen = root/'previous', root/'generated'
    decision = read_json(gen/'decision.json')
    old = read_json(prior/'last-decision.json')
    if decision['status'] not in ('publish','hold') or not re.fullmatch(r'\d+-\d+', decision['run_id']): raise ValueError('Invalid decision')
    integrity = read_json(gen/'feed-integrity.json')
    if any(integrity[k] != 0 for k in ('unexplained_removals','unverified_additions','duplicate_pairs')): raise ValueError('Integrity gate')
    for directory in (prior, gen, root/'backup'):
        subprocess.run([str(engine),'check_artifacts',str(directory/'hosts'),str(directory/'adguard.txt'),'--denylist',str(root/'config/ip-denylist.json')], cwd=root, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True)
    payload = {name:clean_payload(gen/name,prefix) for name,prefix in (('hosts','#'),('adguard.txt','!'))}
    changed = rows(payload['hosts']) != rows(clean_payload(prior/'hosts','#')) or rows(payload['adguard.txt']) != rows(clean_payload(prior/'adguard.txt','!'))
    if decision['status']=='hold' and changed: raise ValueError('HOLD changed payload')
    pairs = [s.split() for s in payload['hosts'].splitlines()]; domains = len({v[1] for v in pairs}); ips = len({v[0] for v in pairs})
    if ips > 10: raise ValueError('Unique IP capacity exceeded')
    if (len(pairs),domains)!=(decision['published_pairs'],decision['published_domains']): raise ValueError('Feed count mismatch')
    now = datetime.now(timezone.utc).isoformat(); decision['generated_at']=now
    decision['last_successful_check']=decision['checked_at'] if decision['status']=='publish' else old.get('last_successful_check','unknown')
    decision['last_dns_change']=now if changed else old.get('last_dns_change','unknown')
    revision = hashlib.sha256(('\n'.join(rows(payload['hosts']))+'\n').encode('ascii')).hexdigest()[:16]
    output.mkdir(mode=0o700); (output/'lists').mkdir(); (output/'monitoring').mkdir()
    snapshot = root/'next-state'; snapshot.mkdir(mode=0o700)
    for d, files, source in [('config',CONFIG,root/'config'),('backup',BACKUP,prior if changed else root/'backup')]:
        (snapshot/d).mkdir()
        for name in files:
            if name in ('health.json','last-decision.json') and d=='backup' and not (source/name).exists(): continue
            shutil.copyfile(source/name,snapshot/d/name)
    (snapshot/'previous').mkdir()
    for name in ('hosts','adguard.txt'):
        p = output/'lists'/name; p.write_text(header(name,decision,revision,ips)+payload[name],encoding='ascii'); shutil.copyfile(p,snapshot/'previous'/name)
    for name in STATE[2:]:
        dest = snapshot/'previous'/name
        if name=='last-decision.json': dest.write_text(json.dumps(decision,sort_keys=True,indent=2)+'\n')
        else: shutil.copyfile(gen/('monitoring/history.json' if name=='history.json' else name),dest)
    preview=root/'public-preview'; aggregate=read_json(preview/'monitoring/latest.json')
    if (aggregate['counts']['published_pairs'],aggregate['counts']['published_domains'])!=(len(pairs),domains): raise ValueError('Dashboard mismatch')
    if aggregate['publication']!=decision['status']: raise ValueError('Dashboard decision mismatch')
    if aggregate.get('pair_history'):
        aggregate['pair_history'] = reconcile_history(aggregate, {tuple(row) for row in pairs}, read_json(gen/'resilience.json'))
    if aggregate.get('ip_audit_summary'):
        registry=read_json(gen/'ip-registry.json')
        reputation=read_json(gen/'merged-reputation.json')
        add_current_audit(aggregate, registry, reputation, now)
        security_file=prior/'security-audit.json'
        old_security=read_json(security_file) if security_file.is_file() else None
        ripe=read_json(gen/'ip-intelligence.json')
        inventory={row['ip'] for row in registry['addresses']}
        full_requested=os.environ.get('AUDIT_RETAINED','false')=='true'
        if full_requested:
            client=Path(os.environ.get('DNS_AI_CLIENT_HOSTS',str(prior/'hosts')))
            if not client.is_file(): client=prior/'hosts'
            ripe=supplement(ripe, inventory, hosts_ips(client), previous=old_security)
        state=update_security(old_security, inventory, reputation, ripe, datetime.now(timezone.utc), full_requested)
        (snapshot/'previous/security-audit.json').write_text(json.dumps(state,sort_keys=True,indent=2)+'\n',encoding='utf-8')
        aggregate['security_audit']=summarize_security(state, {ip for ip,_ in pairs})
    raw_history = snapshot/'previous/history.json'
    if 'history' in aggregate:
        updated = extend_history(aggregate, read_json(prior/'history.json'), read_json(raw_history))
        raw_history.write_text(json.dumps(updated, ensure_ascii=False, indent=2)+'\n', encoding='utf-8')
    for name in DASHBOARD:
        if name not in ('hero.svg', 'coverage.svg', 'latest.json', 'reputation.svg', 'registry.svg', 'history.svg', 'history.json'):
            shutil.copyfile(preview/'monitoring'/name,output/'monitoring'/name)
    (output/'monitoring/latest.json').write_text(json.dumps(aggregate, ensure_ascii=False, indent=2)+'\n', encoding='utf-8')
    (output/'monitoring/history.json').write_text(json.dumps(aggregate.get('history',[]),ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
    (output/'monitoring/history.svg').write_text(render_history(aggregate),encoding='utf-8')
    for name in ('reputation','registry'):
        (output/('monitoring/'+name+'.svg')).write_text(render_audit(aggregate,name),encoding='utf-8')
    coverage = output/'monitoring/coverage.svg'
    observations = aggregate.get('pair_history', [])
    chart = render_coverage(observations, pairs)
    coverage.write_text(chart, encoding='utf-8')
    # Keep the old URL functional as a unified chart, not a special service panel.
    (output/'monitoring/hero.svg').write_text(chart, encoding='utf-8')
    rotation=read_json(gen/'candidate-rotation.json')
    rotation_public={k:rotation[k] for k in ('added_pairs','removed_pairs','unchanged_pairs','removed_still_active','removed_with_repeated_failures','events_dropped') if type(rotation.get(k)) is int and rotation[k]>=0}
    rotation_public['observed_events']=len(rotation.get('events', []))
    rotation_public['candidate_transitions']=len(rotation.get('candidate_transitions', []))
    (output/'monitoring/candidate-rotation.json').write_text(json.dumps(rotation_public,indent=2)+'\n',encoding='ascii')
    (output/'README.md').write_text(render_readme(aggregate),encoding='utf-8')
    subprocess.run([str(engine),'check_artifacts',str(output/'lists/hosts'),str(output/'lists/adguard.txt'),'--denylist',str(root/'config/ip-denylist.json')],cwd=root,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,check=True)
    raw=root/'next-state.tar.gz'
    with tarfile.open(raw,'w:gz') as archive:
        for d in ('config','previous','backup'):
            for p in sorted((snapshot/d).iterdir()): archive.add(p,arcname=f'{d}/{p.name}',recursive=False)
    aad=b'DNSAI1:state:'; nonce=os.urandom(12); enc=aad+nonce+AESGCM(key).encrypt(nonce,raw.read_bytes(),aad)
    if AESGCM(key).decrypt(nonce,enc[len(aad)+12:],aad)!=raw.read_bytes(): raise ValueError('State encryption verification')
    raw.unlink(); (output/'state.tar.gz.enc').write_bytes(enc)
    (output/'state.tar.gz.enc.sha256').write_text(hashlib.sha256(enc).hexdigest()+'  state.tar.gz.enc\n',encoding='ascii')
    manifest={'status':decision['status'],'changed':changed,'domains':domains,'pairs':len(pairs),'revision':revision,'run_id':decision['run_id'],'files':{str(p.relative_to(output)):hashlib.sha256(p.read_bytes()).hexdigest() for p in output.rglob('*') if p.is_file()}}
    (output/'publication.json').write_text(json.dumps(manifest,sort_keys=True,indent=2)+'\n',encoding='ascii')
    print(f"Staged {len(pairs)} pairs, {domains} domains, decision {decision['status']}; changed={changed}")

if __name__=='__main__':
    p=argparse.ArgumentParser(); p.add_argument('--root',type=Path,required=True); p.add_argument('--output',type=Path,required=True); p.add_argument('--engine',type=Path,required=True); a=p.parse_args()
    key = bytes.fromhex(os.environ.pop('DNS_AI_STATE_KEY'))
    if len(key) != 32: raise ValueError('Invalid state key length')
    stage(a.root,a.output,a.engine,key)
