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


def _chart_canvas(height,title,description):
    return [f'<svg xmlns="http://www.w3.org/2000/svg" width="960" height="{height}" viewBox="0 0 960 {height}" role="img" aria-label="{description}">',
            '<defs><linearGradient id="background" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#142941"/><stop offset="1" stop-color="#101827"/></linearGradient></defs>',
            f'<rect width="960" height="{height}" rx="16" fill="url(#background)"/>',
            '<path d="M24 24h6v32h-6z" fill="#5ed5bc"/>',
            '<g font-family="Arial,sans-serif">',
            f'<text x="42" y="46" font-size="26" font-weight="bold" fill="#eef5ff">{title}</text>']


def _value(obj,key):
    val=obj.get(key)
    if val is None: return None
    if type(val) is not int or val < 0: raise ValueError('Invalid public chart metric')
    return val


def _text(parts,x,y,value,size=18,color='#ebf3ff',bold=False,anchor='start'):
    from html import escape
    parts.append(f'<text x="{x}" y="{y}" font-size="{size}" fill="{color}" font-weight="{"bold" if bold else "400"}" text-anchor="{anchor}">{escape(str(value))}</text>')


def _display(value):
    return '—' if value is None else str(value)


def _panel(parts,x,y,width,height):
    parts.append(f'<rect x="{x}" y="{y}" width="{width}" height="{height}" rx="14" fill="#192b41" stroke="#30455b" stroke-width="1"/>')


def _bar(parts,x,y,width,height,segments,total):
    parts.append(f'<rect x="{x}" y="{y}" width="{width}" height="{height}" rx="{height//2}" fill="#405166"/>')
    if not total: return
    offset=0
    for value,color in segments:
        if value is None: return
        end=offset+value
        if end>total: raise ValueError('Chart coverage exceeds total')
        left=x+width*offset/total
        right=x+width*end/total
        if right>left:
            parts.append(f'<rect x="{left:.3f}" y="{y}" width="{right-left:.3f}" height="{height}" rx="3" fill="{color}"/>')
        offset=end


def render_audit(metrics, which):
    if metrics.get("security_audit"):
        from security_charts import render_security
        return render_security(metrics["security_audit"], which)
    summary=metrics.get('ip_audit_summary') or {}
    providers=metrics.get('providers') or {}
    total=_value(summary,'total')
    if which == 'reputation':
        retained=metrics.get('last_provider_audit',{})
        parts=_chart_canvas(444 if retained else 304,'Репутация IP · текущий и последний замер','IP provider reputation observations')
        for i,(source,name) in enumerate(zip(PROVIDERS,('AbuseIPDB','VirusTotal','ThreatFox'))):
            row=providers.get(source,{})
            x=24+310*i
            confirmed=_value(row,'checked_current')
            requests=_value(row,'requests')
            signals=_value(row,'alerts_current')
            errors=_value(row,'errors')
            limited=_value(row,'rate_limited')
            color=('#f59e9e' if signals else '#f7c66b' if (errors or limited or
                   confirmed is not None and total is not None and confirmed<total)
                   else '#5ed5bc' if confirmed and total else '#a7bdd3')
            _panel(parts,x,66,292,334 if retained else 194)
            _text(parts,x+16,96,name,22,bold=True)
            _text(parts,x+16,140,_display(confirmed)+' / '+_display(total),34,color,True)
            _text(parts,x+16,164,'Не запрашивался' if requests==0 else 'IP проверены в этом цикле',16,'#f7c66b' if requests==0 else '#a7bdd3')
            _bar(parts,x+16,175,260,10,[(confirmed,color)],total)
            _text(parts,x+16,210,'Запросы',15,'#a7bdd3')
            _text(parts,x+108,210,'Сигналы',15,'#a7bdd3')
            _text(parts,x+200,210,'Ошибки',15,'#a7bdd3')
            _text(parts,x+16,237,_display(requests),24,bold=True)
            _text(parts,x+108,237,_display(signals if confirmed else None),24,'#f59e9e' if signals else '#ebf3ff',True)
            _text(parts,x+200,237,_display(errors),24,'#f7c66b' if errors else '#ebf3ff',True)
            if retained:
                from datetime import timezone
                historical=retained.get(source,{})
                _text(parts,x+16,265,'Последний цикл с запросами',16,'#bfd1e4',True)
                if historical:
                    date=timestamp(historical['time']).astimezone(timezone(timedelta(hours=3))).strftime('%d.%m %H:%M')
                    _text(parts,x+16,290,date+' UTC+3',16,'#bfd1e4')
                    _text(parts,x+16,324,f"{historical['checked']} / {historical['total']} IP",27,'#5ed5bc',True)
                    _bar(parts,x+16,336,260,12,[(historical['checked'],'#5ed5bc')],historical['total'])
                    _text(parts,x+16,370,'Сигналы на тот момент: '+_display(historical.get('signals')),16,'#bfd1e4')
                else:_text(parts,x+16,300,'Нет подтверждённого замера',16,'#f7c66b')

        _text(parts,24,426 if retained else 286,'—: нет свежего замера. Даже отсутствие сигналов не гарантирует безопасность.',16,'#a7bdd3')
    elif which == 'registry':
        retained=metrics.get('last_provider_audit',{})
        parts=_chart_canvas(360 if retained else 322,'Аудит IP · текущий цикл и накопление','IP registry and audit evidence')
        risk=_value(summary,'flagged')
        _text(parts,936,45,'IP в реестре: '+_display(total),19,'#c7d9ec',True,'end')
        panels=(
            (24,'Текущий цикл','current_full','Все три источника',
             [('current_full','Все 3','#5ed5bc'),('current_partial','Частично','#f7c66b'),('current_unchecked','Нет результата','#65788e')]),
            (490,'Накопленный аудит','fresh','Исторические данные ≤36ч',
             [('fresh','Актуально','#5ed5bc'),('stale','Устарело','#f7c66b'),('partial','Частично','#83a9e3'),('unknown','Не проверено','#65788e')]))
        for x,title,primary,caption,segments in panels:
            full=_value(summary,primary)
            _panel(parts,x,66,446,210)
            _text(parts,x+16,96,title,21,bold=True)
            primary_color='#5ed5bc' if full else '#a7bdd3'
            _text(parts,x+16,140,_display(full)+' / '+_display(total),34,primary_color,True)
            _text(parts,x+16,163,caption,16,'#a7bdd3')
            _bar(parts,x+16,176,414,13,[(_value(summary,k),c) for k,_,c in segments],total)
            for i,(key,label,color) in enumerate(segments):
                col=i%2; row=i//2
                cx=x+17+207*col; cy=218+30*row
                parts.append(f'<circle cx="{cx+5}" cy="{cy-5}" r="5" fill="{color}"/>')
                _text(parts,cx+17,cy,label+': '+_display(_value(summary,key)),16,'#e1edf9')
        _text(parts,24,305,'Накопленные сигналы риска: '+_display(risk),18,'#f59e9e' if risk else '#a7bdd3',True)
        _text(parts,936,305,'Число IP, не DNS-пар. TLS / RPKI — в сводке.',16,'#a7bdd3',anchor='end')
        if retained:
            from datetime import timezone
            dates={r['time'] for r in retained.values() if r.get('checked')==r.get('total') and r.get('total')}
            if len(retained)==3 and len(dates)==1 and all(r.get('checked')==r.get('total') and r.get('total') for r in retained.values()):
                date=timestamp(next(iter(dates))).astimezone(timezone(timedelta(hours=3))).strftime('%d.%m.%Y %H:%M')
                _text(parts,24,338,'Цикл последнего полного аудита трёх баз: '+date+' UTC+3.',18,'#bfd1e4')
            else:_text(parts,24,338,'Полный синхронный замер трёх источников не подтверждён.',18,'#f7c66b')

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


# The longest normal interval in the production cron is 3h. Do not
# draw a continuous observation across a likely absent pass; allow modest
# runner jitter. This is a visual gap rule, not evidence a run was dropped.
MAX_OBSERVATION_GAP = timedelta(hours=3, minutes=30)


class TimeAxis:
    """A continuous elapsed-time scale, never an ordinal cycle axis."""
    def __init__(self, instants, left, right):
        self.left, self.right = left, right
        self.first = min(instants) if instants else None
        self.last = max(instants) if instants else None

    def x(self, instant):
        if self.first == self.last:
            return (self.left+self.right)/2
        return self.left+(self.right-self.left)*(instant-self.first)/(self.last-self.first)

    def labels(self, parts, y):
        from datetime import timezone
        if self.first is None:
            return
        span = self.last-self.first
        fractions = (0,) if not span else (0, 0.5, 1)
        fmt = '%d.%m %H:%M:%S' if span < timedelta(minutes=2) else '%d.%m %H:%M'
        for f in fractions:
            instant = self.first + span*f
            anchor = 'middle' if not span or f==0.5 else 'start' if f==0 else 'end'
            _text(parts,self.x(instant),y,instant.astimezone(
                timezone(timedelta(hours=3))).strftime(fmt),14,'#bfd1e4',anchor=anchor)


def _plot_history(parts, timed_rows, series, left, right, top, bottom, steps=3, missed=()):
    """Render actual samples; retain blank rows and break across missing slots."""
    import math
    axis = TimeAxis([t for t,_ in timed_rows],left,right)
    values = [_value(r,key) for _,r in timed_rows for key,_ in series]
    if not any(v is not None for v in values):
        _text(parts,(left+right)/2,(top+bottom)/2,'Нет сопоставимых замеров',20,'#bfd1e4',anchor='middle')
        axis.labels(parts,bottom+23)
        return
    maximum = max([1]+[v for v in values if v is not None])
    unit=10**max(0,int(math.log10(maximum))-1)
    step=max(1,math.ceil(maximum/steps/unit)*unit);limit=step*steps
    for i in range(steps+1):
        val=i*step;y=bottom-(bottom-top)*i/steps
        parts.append(f'<path d="M{left} {y:.2f}H{right}" stroke="#3c5269" stroke-width="1" stroke-dasharray="4 5"/>')
        _text(parts,left-9,y+5,val,14,'#a7bdd3',anchor='end')
    for key,color in series:
        segment=[]
        def flush():
            if len(segment)>1:
                parts.append(f'<polyline points="{" ".join(segment)}" stroke="{color}" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round" fill="none"/>')
            segment.clear()
        previous=None
        for instant,row in timed_rows:
            val=_value(row,key)
            if val is None or (previous is not None and (
                    instant-previous > MAX_OBSERVATION_GAP or any(previous<t<instant for t in missed))):
                flush()
            if val is None:
                previous=None
                continue
            x=axis.x(instant);y=bottom-(bottom-top)*val/limit
            segment.append(f'{x:.2f},{y:.2f}')
            parts.append(f'<circle cx="{x:.2f}" cy="{y:.2f}" r="2.5" fill="{color}"/>')
            previous=instant
        flush()
    axis.labels(parts,bottom+23)


def _timed_rows(metrics):
    # Keep one shared chronological scale for all panels. In particular,
    # do not drop historical rows lacking TLS or provider observations.
    return sorted(((timestamp(r['time']),r) for r in metrics.get('history',[])), key=lambda item:item[0])[-90:]


def _missed_slots(metrics):
    schedule=metrics.get('workflow_schedule') or {}
    return [timestamp(row['scheduled_at']) for row in schedule.get('slots',[])
            if row.get('status')=='missed'] if schedule.get('status')=='available' else []


def _render_workflow_timeline(parts, schedule, y):
    """Show reported GitHub timestamps separately from inferred cron slots."""
    _text(parts,24,y+22,'GitHub Actions · план и фактические запуски',22,bold=True)
    _panel(parts,24,y+34,912,248)
    if schedule.get('status')!='available':
        _text(parts,42,y+75,'Телеметрия GitHub Actions недоступна',20,'#f7c66b',True)
        _text(parts,42,y+108,'Нельзя определить задержки и пропуски без списка запусков.',17,'#bfd1e4')
        return
    slots=schedule.get('slots',[])
    manual=schedule.get('manual',[])
    unmatched=schedule.get('unmatched',[])
    all_runs=slots+manual+unmatched
    instants=[timestamp(row[k]) for row in all_runs for k in ('scheduled_at','queued_at','started_at','completed_at') if row.get(k)]
    if not instants:
        _text(parts,42,y+75,'Нет наблюдаемых запусков в выбранном интервале',18,'#bfd1e4')
        return
    axis=TimeAxis(instants,180,912)
    ys={'scheduled_at':y+75,'queued_at':y+106,'started_at':y+137,'completed_at':y+168}
    for key,label in (('scheduled_at','План'),('queued_at','В очереди'),('started_at','Старт'),('completed_at','Завершение')):
        cy=ys[key]
        _text(parts,42,cy+5,label,16,'#bfd1e4',True)
        parts.append(f'<path d="M180 {cy}H912" stroke="#3c5269" stroke-width="1"/>')
    def delayed(row):
        return row.get('status')=='delayed' or (row.get('delay_seconds') or 0)>=900
    for row in all_runs:
        status=row.get('status')
        for key,cy in ys.items():
            if not row.get(key):
                continue
            x=axis.x(timestamp(row[key]))
            if key=='scheduled_at':
                color='#f59e9e' if status=='missed' else '#f7c66b' if delayed(row) else '#a7bdd3'
            elif key=='queued_at':
                color='#a7bdd3'
            elif key=='started_at':
                color='#83a9e3' if row in manual else '#a995e3' if row in unmatched else '#f7c66b' if delayed(row) else '#69adff'
            else:
                color='#5ed5bc' if row.get('conclusion')=='success' or (status=='completed' and not row.get('conclusion')) else '#f59e9e'
            parts.append(f'<circle cx="{x:.2f}" cy="{cy}" r="4" fill="{color}"/>')
    axis.labels(parts,y+190)
    _text(parts,42,y+213,f"Задержаны: {sum(delayed(r) for r in slots)} · Без сопоставленного старта: {sum(r.get('status')=='missed' for r in slots)} · Ручные: {len(manual)} · Не сопоставлены: {len(unmatched)}",16,'#bfd1e4')
    _text(parts,42,y+238,'План рассчитан по cron; соответствие запусков предположительное. UTC+3.',15,'#bfd1e4')
    _text(parts,42,y+258,'Красный: нет соответствия / неуспех · жёлтый: задержка ≥15 мин · зелёный: успех.',15,'#bfd1e4')
    _text(parts,42,y+277,'Синие: автоматические старты · светло-синие: ручные · фиолетовые: запуск без соответствия.',15,'#bfd1e4')


def render_history(metrics):
    if 'qualification_observed_at' in metrics:
        return render_client_history(metrics)
    timed_rows=_timed_rows(metrics);rows=[row for _,row in timed_rows]
    schedule=metrics.get('workflow_schedule')
    height=436+(300 if schedule else 0)
    parts=_chart_canvas(height,'DNS · история публикаций и проверок','Published and checked DNS pair history')
    _text(parts,936,44,f'Последние {len(rows)} из {len(metrics.get("history",[]))} замеров',18,'#a7bdd3',anchor='end')
    series=(('records','#99b3ce','Опубликовано'),('checked_pairs','#69adff','Проверено'),
            ('successful_pairs','#5ed5bc','Успешные'),('quarantined','#f7c66b','Карантин'))
    latest=rows[-1] if rows else {}
    for i,(key,color,label) in enumerate(series):
        x=24+232*i
        _panel(parts,x,66,216,78)
        parts.append(f'<rect x="{x+14}" y="82" width="8" height="8" rx="3" fill="{color}"/>')
        _text(parts,x+30,91,label,16,'#bfd1e4')
        _text(parts,x+14,127,_display(_value(latest,key)),30,color,True)
    _panel(parts,24,158,912,236)
    _plot_history(parts,timed_rows,[(k,c) for k,c,_ in series],82,912,179,357,steps=4,missed=_missed_slots(metrics))
    _text(parts,24,420,'Разрывы: отсутствуют сопоставимые замеры или длительный интервал. Время: UTC+3.',15,'#a7bdd3')
    if schedule:_render_workflow_timeline(parts,schedule,436)
    return ''.join(parts)+'</g></svg>\n'


def render_client_history(metrics):
    displayed=_timed_rows(metrics)
    # A long historical hiatus can compress all new points into a few pixels.
    # Retain a separate overview if necessary, with recent panels sharing
    # their own seven-day (actual elapsed time) window. Both are labeled.
    timed_rows=[(t,r) for t,r in displayed if t>=displayed[-1][0]-timedelta(days=7)]
    rows=[row for _,row in timed_rows]
    panels=[
        ('Списки и кандидаты · число DNS-пар',
         (('records','Опубликовано','#5ed5bc'),('candidate_pairs','Кандидаты движка','#99b3ce'),('excluded_pairs','Вне списков','#f7c66b'))),
        ('HTTPS / TLS · фактические выборки текущих циклов',
         (('tls_sampled','Проверено','#99b3ce'),('tls_ok','Успешно','#5ed5bc'),('tls_failed','Отказы','#f59e9e'))),
        ('Репутация IP · фактические циклы',
         (('security_full','Полный охват','#5ed5bc'),('security_partial','Частично','#f7c66b'),('security_unchecked','Не проверено','#99b3ce'))),
        ('IP · сигналы источников (не доказательство угрозы)',
         (('security_signals_current','В этом цикле','#f59e9e'),('security_signals_active','Актуальные','#f7c66b'),('security_signals_historical','Исторические','#99b3ce'))),
        ('Приоритетный TLS-аудит допущенных пар',
         (('client_checked','Проверено','#99b3ce'),('client_ok','Успешно','#5ed5bc'),('client_failed','Отказы','#f59e9e'))),
    ]
    # Always show publication and TLS panels; optional panels are available
    # only when some genuine observation exists.
    panels=[panel for i,panel in enumerate(panels) if i<2 or any(
        _value(row,key) is not None for row in rows for key,_,_ in panel[1])]
    overview = len(displayed)>len(timed_rows)
    if overview:
        panels.insert(0,('История публикаций · широкий интервал',panels[0][1]))
    schedule=metrics.get('workflow_schedule')
    height=96+len(panels)*236+(300 if schedule else 0)
    parts=_chart_canvas(height,'DNS-AI · история публикаций и проверок','DNS client publication and measured TLS sample over time')
    _text(parts,936,45,f'Последние {len(rows)} из {len(metrics.get("history",[]))} замеров',18,'#bfd1e4',anchor='end')
    latest=rows[-1] if rows else {}
    missed=_missed_slots(metrics)
    for i,(title,series) in enumerate(panels):
        top=58+i*236
        panel_rows=displayed if overview and i==0 else timed_rows
        _text(parts,24,top+22,title,22,bold=True)
        if overview:
            _text(parts,936,top+22,('Последние '+str(len(displayed))+' замеров' if i==0 else 'Последние 7 суток'),16,'#bfd1e4',anchor='end')
        _panel(parts,24,top+34,912,194)
        for x,(key,label,color) in zip((42,247,490),series):
            _text(parts,x,top+61,label,17,color,True)
            _text(parts,x,top+90,_display(_value(latest,key)),27,color,True)
        _plot_history(parts,panel_rows,[(key,color) for key,_,color in series],82,912,top+111,top+197,missed=missed)
    end=58+len(panels)*236
    if schedule:
        _render_workflow_timeline(parts,schedule,end)
        end+=300
    _text(parts,24,end+24,'—: нет замера в последнем цикле. Разрывы: нет замера / длительный интервал. UTC+3.',15,'#bfd1e4')
    return ''.join(parts)+'</g></svg>\n'
