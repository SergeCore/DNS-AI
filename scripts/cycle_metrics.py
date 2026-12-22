"""Public presentation aggregates derived from measured engine outputs only.

No raw address inventory, provider responses, credentials or per-pair history
are published. This module does not admit, remove or modify any DNS entry.
"""
from datetime import datetime, timedelta
from service_scope_chart import GROUPS
from coverage_layout import coverage_rows, OTHER

COUNTS = ('total','ok','single','repeated','unknown','stale')
PROVIDERS = ('abuseipdb','virustotal','threatfox')


def timestamp(value):
    dt = datetime.fromisoformat(value)
    if dt.tzinfo is None:
        raise ValueError('Missing observation time zone')
    return dt


def histogram(pairs, observations, now):
    counts = dict.fromkeys(COUNTS, 0)
    for ip, domain in pairs:
        counts['total'] += 1
        record = observations.get(domain+'|'+ip, {})
        failures = record.get('consecutive_unverified', 0)
        try:
            if type(failures) is not int or failures < 0:
                raise ValueError('Invalid observation')
            observed = timestamp(record.get('last_unverified' if failures else 'last_verified',''))
            if observed > now:
                raise ValueError('Future observation')
        except (ValueError,TypeError):
            counts['unknown'] += 1
            continue
        category = 'ok' if failures == 0 else 'single' if failures == 1 else 'repeated'
        counts[category] += 1
        counts['stale'] += int(now-observed > timedelta(hours=24))
    return counts


def percentages(row):
    checked = row['total']-row['unknown']
    row['success_percent'] = round(100*row['ok']/checked) if checked else None
    row['coverage_percent'] = round(100*checked/row['total']) if row['total'] else 0
    return row


def reconcile_history(metrics, pairs, history):
    # The prior engine groups the newly named services in its catch-all.
    # Split just those measured pairs, preserving every historical count.
    rows = [dict(row) for row in coverage_rows(metrics['pair_history'])]
    if not rows:
        return rows
    if sum(r['total'] for r in rows) != len(pairs):
        raise ValueError('Service total differs from published feed')
    by_name = {r['name']: r for r in rows}
    previous_totals = {k:sum(r[k] for r in rows) for k in COUNTS}
    observations = history.get('pairs')
    if not isinstance(observations,dict):
        raise ValueError('Missing pair observations')
    now = timestamp(metrics['time'])
    for name, suffixes in GROUPS:
        matched = {(ip,domain) for ip,domain in pairs if any(
            domain == suffix or domain.endswith('.'+suffix) for suffix in suffixes)}
        alias = {'GitHub Copilot / Visual Studio':'GitHub Copilot','Meta AI / Muse':'Meta AI'}.get(name)
        existing = by_name.get(name) or by_name.get(alias)
        if existing and existing['total'] == len(matched):
            continue
        # The existing Microsoft group already owns copilot.microsoft.com.
        if existing and name == 'Microsoft Copilot':
            matched = {(ip,domain) for ip,domain in matched
                       if domain == 'copilot.cloud.microsoft' or domain.endswith('.copilot.cloud.microsoft')}
        elif existing:
            raise ValueError('Unexpected named service count')
        if not matched:
            continue
        if OTHER not in by_name:
            raise ValueError('Missing historical catch-all')
        counts = histogram(matched, observations, now)
        other = by_name[OTHER]
        if any(other[k] < counts[k] for k in COUNTS):
            raise ValueError('Historical regrouping would change observation totals')
        for k in COUNTS:
            other[k] -= counts[k]
        if existing:
            for k in COUNTS:
                existing[k] += counts[k]
            percentages(existing)
        else:
            row = percentages(dict(counts,name=name))
            rows.append(row)
            by_name[name] = row
        percentages(other)
    if previous_totals != {k:sum(r[k] for r in rows) for k in COUNTS}:
        raise ValueError('Service observation totals changed')
    return coverage_rows(rows)


def registry_freshness(entries, as_of):
    # The DNS decision is timestamped before the registry is enriched. Evaluate
    # audit evidence at the end of the run, not at the earlier DNS decision.
    now = timestamp(as_of)
    totals = dict.fromkeys(('fresh','stale','partial','unknown','flagged'),0)
    for row in entries:
        status = row.get('security','not_assessed')
        providers = row.get('providers_checked',[])
        if not isinstance(providers,list) or not all(p in PROVIDERS for p in providers):
            raise ValueError('Malformed persisted provider coverage')
        if status in ('confirmed_risk','review_required','flagged'):
            totals['flagged'] += 1
        try:
            observed = timestamp(row.get('checked_at',''))
            age = now-observed
            if age < timedelta(0):
                raise ValueError('Future audit observation')
        except (ValueError,TypeError):
            totals['unknown'] += 1
            continue
        if age > timedelta(hours=36):
            totals['stale'] += 1
        elif set(providers) == set(PROVIDERS) and status in (
                'no_correlated_signals','confirmed_risk','review_required'):
            totals['fresh'] += 1
        elif providers:
            totals['partial'] += 1
        else:
            totals['unknown'] += 1
    totals['fresh_percent'] = round(100*totals['fresh']/len(entries)) if entries else 0
    return totals


def add_current_audit(metrics, registry, reputation, as_of=None):
    summary = metrics.get('ip_audit_summary')
    if not isinstance(summary,dict):
        return
    addresses = registry.get('addresses')
    if not isinstance(addresses,list):
        raise ValueError('Missing IP audit inventory')
    inventory = {row['ip'] for row in addresses}
    if len(inventory) != len(addresses) or len(inventory) != summary['total']:
        raise ValueError('IP audit inventory mismatch')
    coverage = reputation.get('diagnostics',{}).get('checked_ips')
    if not isinstance(coverage,dict):
        raise ValueError('Missing completed audit evidence')
    alerts = reputation.get('observations',[]) + reputation.get('retained_observations',[])
    if not all(isinstance(row,dict) for row in alerts):
        raise ValueError('Malformed threat evidence')
    sets = []
    for source in PROVIDERS:
        values = coverage.get(source,[])
        if not isinstance(values,list) or not all(isinstance(v,str) for v in values):
            raise ValueError('Malformed provider coverage')
        confirmed = set(values) & inventory
        row = metrics.get('providers',{}).get(source)
        if not isinstance(row,dict):
            raise ValueError('Missing provider telemetry')
        if len(confirmed) > row.get('requests',0):
            raise ValueError('Completed coverage exceeds requests')
        row['checked_current'] = len(confirmed)
        row['alerts_current'] = len({item['ip'] for item in alerts if item.get('source') == source
                                     and item.get('verdict') == 'malicious' and item.get('ip') in inventory})
        sets.append(confirmed)
    full = set.intersection(*sets)
    any_checked = set.union(*sets)
    summary.update(current_full=len(full),current_partial=len(any_checked-full),
                   current_unchecked=len(inventory-any_checked))
    if as_of is not None:
        summary.update(registry_freshness(addresses,as_of))


def render_audit(metrics, which):
    summary = metrics.get('ip_audit_summary') or {}
    providers = metrics.get('providers') or {}
    parts = ['<svg xmlns="http://www.w3.org/2000/svg" width="960" height="232" viewBox="0 0 960 232" role="img" aria-label="IP audit evidence summary">',
             '<rect width="960" height="232" rx="16" fill="#101a2b"/>',
             '<g font-family="Arial,sans-serif">']
    def label(x,y,value,size=18,color='#ebf3ff'):
        parts.append(f'<text x="{x}" y="{y}" font-size="{size}" fill="{color}">{value}</text>')
    def n(obj,key):
        value=obj.get(key)
        if value is None: return '—'
        if type(value) is not int or value < 0: raise ValueError('Invalid public audit metric')
        return str(value)
    if which == 'reputation':
        label(24,33,'Репутация IP · текущий цикл',24)
        label(24,60,'Источник',15,'#bfd1e4')
        for x,title in ((300,'Запросы'),(475,'Подтверждённые'),(700,'Сигналы'),(840,'Ошибки')):
            label(x,60,title,15,'#bfd1e4')
        for i,(source,name) in enumerate(zip(PROVIDERS,('AbuseIPDB','VirusTotal','ThreatFox'))):
            row=providers.get(source,{})
            y=72+43*i
            parts.append(f'<rect x="24" y="{y}" width="912" height="36" rx="6" fill="#1e293b"/>')
            label(40,y+25,name,21)
            for x,key in ((320,'requests'),(520,'checked_current'),(730,'alerts_current'),(860,'errors')):
                label(x,y+25,n(row,key),21)
        label(24,218,'Подтверждённый результат запроса не является гарантией безопасности.',15,'#bfd1e4')
    elif which == 'registry':
        label(24,33,'Аудит IP · текущие и накопленные проверки',24)
        label(24,67,'IP в реестре: '+n(summary,'total'),20)
        label(24,105,'Все 3 источника: '+n(summary,'current_full')+'  ·  Частично: '+n(summary,'current_partial')+'  ·  Нет результата: '+n(summary,'current_unchecked'),19)
        label(24,144,'Актуальный полный аудит (≤36 ч): '+n(summary,'fresh'),20)
        label(24,178,'Устарело: '+n(summary,'stale')+'  ·  Частично: '+n(summary,'partial')+'  ·  Не проверено: '+n(summary,'unknown')+'  ·  Риск: '+n(summary,'flagged'),19)
        label(24,217,'TLS и RIPEstat / RPKI — независимые показатели в общей сводке.',15,'#bfd1e4')
    else:
        raise ValueError('Unknown audit chart')
    return ''.join(parts)+'</g></svg>\n'


HISTORY_FIELDS = ('checked_pairs','successful_pairs','stale_pairs')


def extend_history(metrics, previous, private_history):
    if 'history' not in metrics:
        return private_history
    history = metrics['history']
    if not history or history[-1]['time'] != metrics['time']:
        raise ValueError('Missing current publication history point')
    old = {row['time']:row for row in previous if isinstance(row,dict) and 'time' in row}
    for row in history:
        source = old.get(row['time'],{})
        for key in HISTORY_FIELDS:
            if key in source:
                value = source[key]
                if type(value) is not int or value < 0 or value > row.get('records',0):
                    raise ValueError('Invalid prior aggregate observation')
                row[key] = value
    rows = metrics.get('pair_history',[])
    if rows:
        last = history[-1]
        last.update(checked_pairs=sum(row['total']-row['unknown'] for row in rows),
                    successful_pairs=sum(row['ok'] for row in rows),
                    stale_pairs=sum(row['stale'] for row in rows))
    public = {row['time']: row for row in history}
    # Preserve the engine's full private history; add only reviewed aggregate scalars.
    result = []
    for row in private_history:
        new = dict(row)
        for key in HISTORY_FIELDS:
            if key in public.get(row.get('time'),{}):
                new[key] = public[row['time']][key]
        result.append(new)
    return result


def render_history(metrics):
    rows = metrics.get('history',[])[-40:]
    h=250
    parts=['<svg xmlns="http://www.w3.org/2000/svg" width="960" height="250" viewBox="0 0 960 250" role="img" aria-label="Published and checked DNS pair history">',
           '<rect width="960" height="250" rx="16" fill="#101a2b"/>',
           '<g font-family="Arial,sans-serif">',
           '<text x="24" y="34" font-size="24" fill="#ebf3ff">DNS · история публикаций и проверок</text>']
    ceiling=max([1]+[row.get('records',0) for row in rows])
    for key,color,label,x in (('records','#94a3b8','Опубликовано',24),
                              ('checked_pairs','#60a5fa','Проверено',268),
                              ('successful_pairs','#52c7a3','Успешные',512)):
        last = rows[-1].get(key) if rows else None
        value = '—' if last is None else str(last)
        parts.append(f'<rect x="{x}" y="48" height="8" width="18" fill="{color}"/><text x="{x+26}" y="58" font-size="16" fill="#dce8f8">{label}: {value}</text>')
        pts=[]
        for i,row in enumerate(rows):
            value=row.get(key)
            if value is None:
                if pts: parts.append(f'<polyline points="{" ".join(pts)}" fill="none" stroke="{color}" stroke-width="3"/>')
                pts=[]
                continue
            if type(value) is not int or not 0 <= value <= ceiling:
                raise ValueError('Invalid history chart count')
            xval=40+int(880*i/max(1,len(rows)-1))
            yval=200-int(120*value/ceiling)
            pts.append(f'{xval},{yval}')
            parts.append(f'<circle cx="{xval}" cy="{yval}" r="2" fill="{color}"/>')
        if pts: parts.append(f'<polyline points="{" ".join(pts)}" fill="none" stroke="{color}" stroke-width="3"/>')
    parts.append('<text x="24" y="236" font-size="15" fill="#bfd1e4">Последние 40 циклов. Пропуски — нет исторических данных по проверкам.</text></g></svg>')
    return ''.join(parts)+'\n'
