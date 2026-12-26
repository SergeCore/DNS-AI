"""Client publication is a projection of the engine, gated by positive qualification.
The engine's retained inventory and encrypted history remain independent.
"""
import hashlib
import ipaddress
from datetime import datetime, timezone
from coverage_layout import OTHER, SERVICES, SERVICE_CARDS
from service_scope_chart import GROUPS
from cycle_metrics import _chart_canvas, _panel, _text, _display, _value, _bar, timestamp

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

# The first legacy projection wrote the exclusion count into the quarantine
# field and represented its earlier allowlist test as a new test each cycle.
# Only rows from that known schema/version are migrated; older history remains.
LEGACY_PROJECTION_START = datetime(2026,12,22,20,30,18,tzinfo=timezone.utc)


def migrate_history(rows):
    result=[]
    for raw in rows:
        row=dict(raw)
        if ('candidate_pairs' not in row and timestamp(row['time']) >= LEGACY_PROJECTION_START
                and row.get('checked_pairs') == row.get('successful_pairs') == row.get('records')
                and isinstance(row.get('quarantined'),int)):
            excluded=row.pop('quarantined')
            row['candidate_pairs']=row['records']+excluded
            row['excluded_pairs']=excluded
            for key in ('checked_pairs','successful_pairs','stale_pairs'):
                row.pop(key,None)
        result.append(row)
    return result


def service_coverage(working, candidates, services):
    # Use one classification pass for both sets so every record is counted once.
    groups=list(GROUPS)
    groups.extend((ALIASES.get(item['name'],item['name']),item['roots']) for item in services['services'])
    folded={name:dict(name=name,published_pairs=0,candidate_pairs=0,published_domains=0,candidate_domains=0)
            for name in SERVICE_CARDS}
    domains={name:(set(),set()) for name in folded}
    for ip,domain in candidates:
        name=next((label for label,roots in groups if any(domain==r or domain.endswith('.'+r) for r in roots)),OTHER)
        if name not in folded: name=OTHER
        row=folded[name]
        row['candidate_pairs']+=1; domains[name][1].add(domain)
        if (ip,domain) in working:
            row['published_pairs']+=1; domains[name][0].add(domain)
    for name,row in folded.items():
        row['published_domains'],row['candidate_domains']=map(len,domains[name])
    return sorted(folded.values(),key=lambda r:(r['name']==OTHER,-r['published_pairs'],-r['candidate_pairs'],r['name']))


def project_dashboard(metrics, working, candidates, services, prior_history, now):
    # Preserve the engine's genuine historical observations and measurements.
    # The client's admission rule is not a new successful network probe.
    metrics['client_coverage']=service_coverage(working,candidates,services)
    metrics['qualification_observed_at']=OBSERVED_AT.isoformat()
    metrics['counts']['published_pairs']=len(working); metrics['counts']['published_domains']=len({d for _,d in working})
    infra=metrics.setdefault('infrastructure',{})
    infra['unique_ips']=len({ip for ip,_ in working}); infra['unique_domains']=len({d for _,d in working})
    infra['mapping_count']=len(working)
    q={'candidate_pairs':len(candidates),'working_pairs':len(working),'excluded_pairs':len(candidates-working),
       'candidate_domains':len({d for _,d in candidates}), 'uncovered_domains':len({d for _,d in candidates}-{d for _,d in working})}
    metrics['qualification']=q
    # Preserve the available published history, not just the display window.
    # A finite fail-closed bound protects the public JSON release size; archive
    # or explicitly migrate before reaching it rather than silently dropping data.
    rows=migrate_history([r for r in prior_history if r.get('time')!=metrics['time']])
    if len(rows)>=2000:
        raise ValueError('Public history capacity reached; archival migration required')
    row={'time':metrics['time'],'records':len(working),'candidate_pairs':len(candidates),
         'excluded_pairs':q['excluded_pairs']}
    audit=metrics.get('existing_audit',{})
    if all(type(audit.get(k)) is int for k in ('sampled','tls_ok','tls_failed')):
        if audit['tls_ok']+audit['tls_failed'] != audit['sampled']:
            raise ValueError('Inconsistent TLS cycle counters')
        row.update(tls_sampled=audit['sampled'],tls_ok=audit['tls_ok'],tls_failed=audit['tls_failed'])
    if type(metrics['counts'].get('quarantined_new')) is int:
        row['new_quarantined']=metrics['counts']['quarantined_new']
    rows.append(row)
    metrics['history']=rows
    return metrics


def _local_time(value,seconds=False):
    from datetime import timedelta
    return timestamp(value).astimezone(timezone(timedelta(hours=3))).strftime('%d.%m.%Y %H:%M:%S' if seconds else '%d.%m.%Y %H:%M')


def render_status(metrics):
    q=metrics['qualification']; d=metrics['counts']['published_domains']; n=q['working_pairs']; c=q['candidate_pairs']; x=q['excluded_pairs']; u=q['uncovered_domains']
    expanded=metrics.get('client_tls_audit');base=626 if metrics.get('comparison') else 526
    parts=_chart_canvas(base+(218 if expanded else 0),'DNS-AI · состояние публикации','DNS-AI client publication and measured checks')
    _text(parts,936,45,'Цикл: '+_local_time(metrics['time'])+' UTC+3',18,'#bfd1e4',anchor='end')
    for i,(label,value,color) in enumerate((('В клиентских списках',n,'#5ed5bc'),('Кандидатов движка',c,'#ebf3ff'),('В резерве / вне списков',x,'#f7c66b'))):
        x0=24+310*i;_panel(parts,x0,66,292,105)
        _text(parts,x0+16,96,label,18,'#bfd1e4');_text(parts,x0+16,143,value,40,color,True)
    _bar(parts,24,185,912,16,[(n,'#5ed5bc'),(x,'#718096')],c)
    _text(parts,24,225,f'Домены с опубликованными парами: {d} / {d+u}',22,bold=True)
    _text(parts,24,251,f'Без пары: {u}  ·  IP в списках: {metrics.get("infrastructure",{}).get("unique_ips",0)}  ·  Новый карантин: {_display(_value(metrics["counts"],"quarantined_new"))}',18,'#bfd1e4')
    audit=metrics.get('existing_audit',{});p=metrics.get('providers',{}).get('ripestat',{});r=metrics.get('ip_audit_summary',{})
    if 'security_audit' in metrics:
        source=metrics['security_audit']['sources']['ripestat']
        p={'observed':source['checked_current'],'rpki_valid':source['checked_current']-source['signals_current']-source['unknown_current'],'rpki_invalid':source['signals_current']}
    cards=(('TLS · текущая выборка',_display(_value(audit,'tls_ok'))+' / '+_display(_value(audit,'sampled')),'Отказы: '+_display(_value(audit,'tls_failed'))),
           ('RIPEstat / RPKI · цикл',_display(_value(p,'rpki_valid'))+' / '+_display(_value(p,'observed')),'Невалидных: '+_display(_value(p,'rpki_invalid'))),
           ('Репутация · все 3 базы',_display(_value(r,'current_full'))+' / '+_display(_value(r,'total')),'Не проверено: '+_display(_value(r,'current_unchecked'))))
    for i,(label,val,note) in enumerate(cards):
        x0=24+310*i;_panel(parts,x0,265,292,131);_text(parts,x0+16,290,label,18,'#bfd1e4');_text(parts,x0+16,327,val,30,'#ebf3ff',True);_text(parts,x0+16,351,note,16,'#bfd1e4')
        rows=((audit,'sampled','tls_ok','tls_failed'),(p,'observed','rpki_valid','rpki_invalid'),(r,'total','current_full','current_partial'))
        row,total,ok,bad=rows[i];_bar(parts,x0+16,364,260,14,[(_value(row,ok),'#5ed5bc'),(_value(row,bad),'#f7c66b' if i==2 else '#f59e9e')],_value(row,total))
    _text(parts,24,425,'Допуск к публикации: '+_local_time(metrics['qualification_observed_at'])+' UTC+3 · исторический замер TLS.',17,'#bfd1e4')
    age=(timestamp(metrics['time'])-timestamp(metrics['qualification_observed_at'])).total_seconds()
    if age>86400:_text(parts,936,425,'Старше 24ч',17,'#f7c66b',True,'end')
    cycle=metrics.get('cycle',{})
    if cycle:
        trigger={'schedule':'Автоматический','workflow_dispatch':'Ручной','push':'Контрольный'}[cycle['trigger']]
        _text(parts,24,456,trigger+' запуск · №'+cycle['run_id'],19,'#ebf3ff',True)
        _text(parts,24,482,'Старт: '+_local_time(cycle['started_at'],True)+' · Подготовлено: '+_local_time(cycle['prepared_at'],True)+' · UTC+3',18,'#bfd1e4')
    else:_text(parts,24,470,'Время фактического старта не записано; см. GitHub Actions.',18,'#bfd1e4')
    _text(parts,24,509,'Статус: '+('решение: публикация допустима' if metrics['publication']=='publish' else 'сохранён предыдущий список'),20,'#5ed5bc' if metrics['publication']=='publish' else '#f7c66b',True)
    comp=metrics.get('comparison')
    if comp:
        _text(parts,24,540,f"К предыдущему циклу: +{comp['added_pairs']} / −{comp['removed_pairs']} пар · +{comp['added_domains']} / −{comp['removed_domains']} доменов",19,'#f7c66b' if comp['removed_pairs'] else '#5ed5bc',True)
        if 'previous_candidates' in comp:_text(parts,24,568,f"Кандидаты: {comp['previous_candidates']} → {q['candidate_pairs']} · вне клиентских списков: {q['excluded_pairs']}",18,'#bfd1e4')
        old=comp.get('previous_tls_sampled');current=audit.get('sampled')
        if old and current:
            _text(parts,24,595,f"TLS: {comp['previous_tls_ok']}/{old} → {audit['tls_ok']}/{current} · выборки могут отличаться",19,'#f7c66b' if audit['tls_ok']/current < comp['previous_tls_ok']/old else '#bfd1e4')
        else:_text(parts,24,595,'Предыдущий сопоставимый TLS-замер отсутствует.',18,'#bfd1e4')

    if expanded:
        y=base+7;_panel(parts,24,y,912,195)
        _text(parts,42,y+29,'Расширенная TLS-проверка · клиентский приоритет',22,bold=True)
        for i,(group,label) in enumerate((('published','Допущенные пары'),('excluded','Резервная выборка'))):
            x0=42+455*i;total=expanded[group+'_total'];n=expanded[group+'_checked'];ok=expanded[group+'_ok'];failed=expanded[group+'_failed']
            _text(parts,x0,y+60,label,18,'#bfd1e4',True);_text(parts,x0,y+88,f'{n} / {total} проверено',23,'#ebf3ff',True)
            _bar(parts,x0,y+102,410,19,[(ok,'#5ed5bc'),(failed,'#f59e9e')],total)
            _text(parts,x0,y+146,f'Успех: {ok} · отказы: {failed} · не проверено: {total-n}',16,'#bfd1e4')
            _text(parts,x0,y+167,f"TLS-сертификат: {expanded[group+'_certificate']} · таймаут: {expanded[group+'_timeout']} · сеть: {expanded[group+'_network']}",15,'#bfd1e4')
        if expanded['deferred_additions']:_text(parts,42,y+187,'Не допущено новых пар: '+str(expanded['deferred_additions']),16,'#f7c66b')
    return ''.join(parts)+'</g></svg>\n'


def render_client_coverage(metrics):
    rows=metrics['client_coverage'];history=metrics.get('pair_history',[])
    complete=all(row['candidate_pairs'] is not None for row in rows)
    height=184+72*len(rows)
    parts=_chart_canvas(height,'DNS-пары · покрытие и надёжность сервисов','Published coverage and historical TLS observations by service')
    from coverage_layout import coverage_rows, ALIASES as DISPLAY_ALIASES
    observations={DISPLAY_ALIASES.get(r['name'],r['name']):r for r in coverage_rows(history)}
    stamp=metrics.get('coverage_candidate_observed_at');total=metrics.get('coverage_candidate_total')
    _text(parts,24,66,'Кандидаты: '+_local_time(stamp)+' UTC+3 · '+str(total)+' пар' if complete and stamp else 'Количество опубликованных пар',17,'#bfd1e4')
    hist_stamp=metrics.get('engine_history_observed_at') or metrics['time'];_text(parts,24,88,'История проверок кандидатов: '+_local_time(hist_stamp)+' UTC+3' if history else 'Исторических наблюдений нет',17,'#bfd1e4')
    _text(parts,24,116,'Сервис',18,'#bfd1e4',True);_text(parts,316,116,'В списках / кандидаты',18,'#bfd1e4',True);_text(parts,618,116,'Накопленные результаты',18,'#bfd1e4',True)
    for x0,label,color in ((618,'Успех','#5ed5bc'),(690,'1 отказ','#f7c66b'),(762,'Повтор','#f59e9e'),(834,'Нет данных','#a7bdd3')):_text(parts,x0,139,label,14,color)
    colors=('#5ed5bc','#f7c66b','#f59e9e','#718096')
    for i,row in enumerate(rows):
        y=148+i*72;name=row['name'];n=row['published_pairs'];c=row['candidate_pairs'];obs=observations.get(name)
        _panel(parts,24,y,912,66);_text(parts,36,y+27,name,18,bold=True)
        if complete:
            _text(parts,316,y+23,f'{n} / {c}',23,'#5ed5bc' if n else '#a7bdd3',True)
            _text(parts,573,y+23,f'Вне: {c-n}',16,'#f7c66b' if c>n else '#bfd1e4',anchor='end')
            _bar(parts,316,y+36,257,17,[(n,colors[0]),(c-n,colors[3])],c)
        else:
            _text(parts,316,y+23,n,22,'#5ed5bc',True)
            _bar(parts,316,y+36,257,17,[(n,colors[0])],max([1]+[r['published_pairs'] for r in rows]))
        if obs:
            values=[obs[k] for k in ('ok','single','repeated','unknown')];xs=(618,690,762,834)
            for x0,value,color in zip(xs,values,colors):_text(parts,x0,y+23,value,20,color,True)
            _bar(parts,618,y+36,286,17,list(zip(values,colors)),obs['total'])
            _text(parts,36,y+48,'Устарело >24ч: '+str(obs['stale']),15,'#bfd1e4')
        else:
            _text(parts,618,y+26,'— нет данных',18,'#a7bdd3')
    _text(parts,24,height-12,'Зелёный: успех/допуск · жёлтый: 1 отказ · красный: повтор · серый: нет данных / вне списка.',15,'#bfd1e4')
    return ''.join(parts)+'</g></svg>\n'

def sha(path): return hashlib.sha256(path.read_bytes()).hexdigest()
