"""Client publication is a projection of the engine, gated by positive qualification.
The engine's retained inventory and encrypted history remain independent.
"""
import hashlib
import ipaddress
from datetime import datetime, timezone
from coverage_layout import OTHER, SERVICES
from service_scope_chart import GROUPS

CONTINUITY = 'monitoring/engine-continuity.json'
OBSERVED_AT = datetime(2026,12,22,21,24,tzinfo=timezone.utc)
ALIASES = {'OpenAI':'ChatGPT / OpenAI','Anthropic':'Claude / Anthropic',
           'Google AI':'Gemini / Google AI','JetBrains':'JetBrains AI',
           'xAI':'Grok / xAI','Microsoft':'Microsoft Copilot','Mistral':'Mistral AI'}

def parse_pairs(text):
    pairs=set()
    for raw in text.splitlines():
        if not raw.strip() or raw.startswith('#'):
            continue
        ip, domain = raw.split()
        addr=ipaddress.ip_address(ip)
        if not addr.is_global or addr.is_multicast or domain != domain.lower() or (ip,domain) in pairs:
            raise ValueError('Invalid or duplicate qualification mapping')
        pairs.add((ip,domain))
    return pairs

def read_policy(path):
    pairs=parse_pairs(path.read_text(encoding='ascii'))
    if not pairs: raise ValueError('Empty qualification policy')
    return pairs

def render_payload(pairs):
    ordered=sorted(pairs,key=lambda p:(p[1],ipaddress.ip_address(p[0]).version,int(ipaddress.ip_address(p[0]))))
    return {'hosts': ''.join(f'{ip} {d}\n' for ip,d in ordered),
            'adguard.txt': ''.join(f'||{d}^$dnsrewrite=NOERROR;{"AAAA" if ":" in ip else "A"};{ip}\n' for ip,d in ordered)}

def qualified_projection(engine_payload, policy):
    candidates=parse_pairs(engine_payload['hosts'])
    working=candidates & policy
    if not working:
        raise ValueError('No positively qualified mappings; refuse empty publication')
    return render_payload(working),working,candidates

def project_dashboard(metrics, working, candidates, services, prior_history, now):
    folded={}
    groups=list(GROUPS)
    groups.extend((ALIASES.get(item['name'],item['name']),item['roots']) for item in services['services'])
    for ip,domain in working:
        name=next((label for label,roots in groups if any(domain==r or domain.endswith('.'+r) for r in roots)),OTHER)
        if name not in SERVICES: name=OTHER
        folded[name]=folded.get(name,0)+1
    age=(datetime.fromisoformat(now.replace('Z','+00:00'))-OBSERVED_AT).total_seconds()
    metrics['pair_history']=[dict(name=n,total=c,ok=c,single=0,repeated=0,unknown=0,
                                  stale=c if age>86400 else 0,success_percent=100,coverage_percent=100)
                             for n,c in sorted(folded.items(),key=lambda x:(x[0]==OTHER,x[0]))]
    metrics['counts']['published_pairs']=len(working); metrics['counts']['published_domains']=len({d for _,d in working})
    infra=metrics.setdefault('infrastructure',{})
    infra['unique_ips']=len({ip for ip,_ in working}); infra['unique_domains']=len({d for _,d in working})
    infra['mapping_count']=len(working)
    q={'candidate_pairs':len(candidates),'working_pairs':len(working),'excluded_pairs':len(candidates-working),
       'candidate_domains':len({d for _,d in candidates}), 'uncovered_domains':len({d for _,d in candidates}-{d for _,d in working})}
    metrics['qualification']=q
    rows=[dict(r) for r in prior_history if r.get('time')!=metrics['time']][-89:]
    rows.append({'time':metrics['time'],'records':len(working),'quarantined':q['excluded_pairs'],
                 'checked_pairs':len(working),'successful_pairs':len(working),'stale_pairs':len(working) if age>86400 else 0})
    metrics['history']=rows
    return metrics

def render_status(metrics):
    q=metrics['qualification']; d=metrics['counts']['published_domains']; n=q['working_pairs']; c=q['candidate_pairs']; x=q['excluded_pairs']; u=q['uncovered_domains']
    return (f'<svg xmlns="http://www.w3.org/2000/svg" width="960" height="160" viewBox="0 0 960 160" role="img" aria-label="Verified DNS publication">'
            '<rect width="960" height="160" rx="16" fill="#101a2b"/>'
            '<g font-family="Arial,sans-serif"><text x="24" y="34" font-size="24" fill="#e2e8f0" font-weight="bold">DNS-AI | Verified publication</text>'
            f'<text x="24" y="77" font-size="32" fill="#5ed5bc" font-weight="bold">{n} / {c}</text>'
            '<text x="24" y="105" font-size="15" fill="#a7bdd3">Qualified / engine candidates</text>'
            f'<text x="330" y="77" font-size="32" fill="#f7c66b">{x}</text><text x="330" y="105" font-size="15" fill="#a7bdd3">Excluded from client feeds</text>'
            f'<text x="660" y="77" font-size="32" fill="#e2e8f0">{d} / {d+u}</text><text x="660" y="105" font-size="15" fill="#a7bdd3">Domains with qualified pairs</text>'
            '<text x="24" y="140" font-size="15" fill="#a7bdd3">TLS qualification is route-dependent. Excluded pairs remain in the engine for rechecks.</text></g></svg>\n')

def sha(path): return hashlib.sha256(path.read_bytes()).hexdigest()
