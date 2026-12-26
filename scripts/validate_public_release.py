#!/usr/bin/env python3
"""Fail closed on unexpected public release contents, before transfer or publication.

Inspect only public outputs; never decrypt the state. Run on a quiescent staging
directory. Diagnostics contain fixed categories, never rejected input values.
"""
import argparse
import hashlib
import ipaddress
import json
import math
import re
import stat
from datetime import datetime
from pathlib import Path
from xml.etree import ElementTree as ET
from dashboard_readme import render_readme
from service_scope_chart import render_service_scope_svg
from coverage_layout import SERVICES, render_coverage
from cycle_metrics import render_audit, render_history
from workflow_schedule import validate_timeline
from qualification import CONTINUITY, render_status, render_client_coverage, read_policy
from coverage_layout import SERVICE_CARDS, OTHER

METRICS = {
    "qualification": "candidate_pairs working_pairs excluded_pairs candidate_domains uncovered_domains",
    "counts": "published_domains published_pairs verified_new quarantined_new retired_old",
    "infrastructure": "unique_ips unique_domains mapping_count tested_ips untested_ips tls_ok_ips",
    "service_ip_matrix": "total_groups sampled_groups unsampled_groups tls_ok_groups services",
    "existing_audit": "sampled tls_ok tls_failed",
    "waitlist": "total_waiting quarantined promoted archived_candidates",
    "resilience": "published_pairs sampled_pairs tls_verified_pairs unverified_pairs suspected_pairs",
    "feed_integrity": "published_pairs previous_pairs retirements additions unexplained_removals unverified_additions duplicate_pairs",
    "probe_budget": "logical_checks actual_requests deferred_requests cache_hits max_requests",
    "failover": "swaps promotions",
    "donor_inventory": "donor_unique_ips published_unique_ips new_unique_ips donor_pairs",
    "security_signals": "blocked_by_policy rpki_quarantined reputation_quarantined tls_quarantined http_warnings",
    "lifecycle_counts": "active standby candidate pending_validation quarantined retired",
    "ip_audit_summary": "total fresh stale partial unknown flagged fresh_percent current_full current_partial current_unchecked"
}
PROVIDERS = {'abuseipdb', 'virustotal', 'threatfox', 'ripestat'}
ROTATION = set('added_pairs removed_pairs unchanged_pairs removed_still_active removed_with_repeated_failures events_dropped observed_events candidate_transitions'.split())
SVG_LABELS = {
    "hero": "DNS-AI Observatory: иллюстрация сетевого мониторинга и защиты",
    "status": "DNS-AI: сводка действительных измерений",
    "coverage": "Historical published DNS pair observations",
    "history": "Historical published DNS mapping counts",
    "reputation": "Актуальная репутация по AbuseIPDB, VirusTotal и ThreatFox",
    "registry": "Unique IP reputation security audit"
}
SVG_TEXT = SERVICES | set("""AbuseIPDB
AbuseIPDB · VirusTotal · ThreatFox · сохранённые результаты (не TLS)
CapCut
ChatGPT / OpenAI
Claude / Anthropic
Cursor
DNS · Availability · IP Intelligence · Monitoring
DNS-AI
DNS-AI / PREMIUM MONITORING
DNS-записи · история публикаций
DNS-пары · накопленная история
DeepL
ElevenLabs
Gemini / Google AI
Grok / xAI
HTTPS / TLS выборка
IP Registry · Security Intelligence
IP Reputation Intelligence
IP-АДРЕС
JetBrains AI
Microsoft Copilot
Mistral AI
NETWORK INTELLIGENCE
Observatory
RIPEstat / RPKI
RPKI valid / запросов · не оценка приватности
TLS, RPKI и HTTP-пробы не доказывают отсутствие логирования или доступность из другой страны.
ThreatFox
VirusTotal
Другие сервисы
ЖИЗНЕННЫЙ ЦИКЛ
Зелёный: успех · жёлтый: один отказ · красный: повторные · серый: нет истории
ИСТОЧНИКИ
РЕПУТАЦИЯ
Три независимых источника · недавние проверки IP и запросы текущего запуска
Уникальные IP
ЧАСТИЧНЫЙ АУДИТ
Частный мониторинг · Проверяемые измерения · Контроль публикации
СИГНАЛ УГРОЗЫ
АКТУАЛЬНЫЙ АУДИТ
НЕТ АКТУАЛЬНЫХ ДАННЫХ
Нет измерений сервис/IP
Успех / проверено · охват / всего · старше 24ч
Сервисы / проверка IP
Только текущий запуск · серый = нет замера
Успех
Отказ
Нет пробы
Истории пока нет
IP Registry · ожидание измерений
Нет подтверждённых данных полного аудита
DNS-записи
Нет замеров
Выборка GitHub Runner отсутствует
Нет подтверждённых данных RIPEstat
Реальные опубликованные снимки, последние 40 запусков""".splitlines())
CHARTS = set(SVG_LABELS)
FILES = {'README.md', 'publication.json', 'state.tar.gz.enc', 'state.tar.gz.enc.sha256',
         'lists/hosts', 'lists/adguard.txt', 'monitoring/latest.json', 'monitoring/history.json',
         'monitoring/candidate-rotation.json'} | {'monitoring/'+n+'.svg' for n in CHARTS}

QUALIFIED_FILES = FILES | {CONTINUITY}

def need(condition, category):
    if not condition:
        raise ValueError(category)

def pairs(items):
    result = dict(items)
    need(len(result) == len(items), 'duplicate JSON key')
    return result

def jread(path):
    return json.loads(path.read_text(encoding='utf-8'), object_pairs_hook=pairs)

def num(value):
    return type(value) in (int, float) and 0 <= value <= 10**12 and math.isfinite(value)

def keys(obj, permitted, required=()):
    need(type(obj) is dict and set(required) <= obj.keys() <= set(permitted), 'unexpected JSON fields')

def metrics(obj, field_list):
    keys(obj, field_list.split())
    need(all(v is None or num(v) for v in obj.values()), 'invalid metric')

def timestamp(value):
    need(type(value) is str and re.fullmatch(r'[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,6})?(?:Z|[+-][0-9]{2}:[0-9]{2})', value), 'invalid timestamp')
    need(datetime.fromisoformat(value.replace('Z','+00:00')).tzinfo is not None, 'missing timezone')

def validate_security_audit(audit):
    fields='time total published_total requested_full last_full_attempt last_full_reputation last_full_audit sources signals_current signals_active signals_historical'.split()
    keys(audit,fields,fields)
    timestamp(audit['time'])
    need(type(audit['requested_full']) is bool, 'invalid full audit marker')
    for field in ('total','published_total','signals_current','signals_active','signals_historical'):
        need(type(audit[field]) is int and num(audit[field]), 'invalid security count')
    total=audit['total'];published=audit['published_total']
    need(published<=total and all(audit[k]<=total for k in ('signals_current','signals_active','signals_historical')), 'invalid security totals')
    now=datetime.fromisoformat(audit['time'].replace('Z','+00:00'))
    for field in ('last_full_attempt','last_full_reputation','last_full_audit'):
        row=audit[field]
        if row is not None:
            keys(row,('time','total'),('time','total'));timestamp(row['time'])
            need(type(row['total']) is int and num(row['total']) and datetime.fromisoformat(row['time'].replace('Z','+00:00'))<=now,'invalid full audit observation')
    keys(audit['sources'],PROVIDERS,PROVIDERS)
    counts='requests errors rate_limited checked_current signals_current unconfirmed fresh stale never_checked published_checked_current published_fresh published_stale published_never_checked signals_active signals_historical unknown_current unknown_fresh'.split()
    for row in audit['sources'].values():
        fields=counts+['status','last_success'];keys(row,fields,fields)
        need(row['status'] in ('not_configured','no_requests','partial','rate_limited','complete','error'),'invalid source status')
        need(all(type(row[k]) is int and num(row[k]) for k in counts),'invalid source count')
        need(row['checked_current']+row['errors']+row['unconfirmed']==row['requests'] and row['rate_limited']<=row['errors'],'invalid source requests')
        need(row['fresh']+row['stale']+row['never_checked']==total and row['published_fresh']+row['published_stale']+row['published_never_checked']==published,'invalid source coverage')
        need(row['published_checked_current']<=min(row['checked_current'],published) and row['published_fresh']<=row['fresh'] and row['published_stale']<=row['stale'] and row['published_never_checked']<=row['never_checked'],'invalid published coverage')
        need(row['signals_current']+row['unknown_current']<=row['checked_current']<=total and row['signals_active']+row['unknown_fresh']<=row['fresh'] and row['signals_historical']<=total-row['signals_active'],'invalid source signals')
        if row['last_success'] is not None:
            timestamp(row['last_success']);need(datetime.fromisoformat(row['last_success'].replace('Z','+00:00'))<=now,'future source timestamp')
        else: need(row['fresh']+row['stale']==0,'missing source evidence')

def validate_dashboard(obj, history):
    base = {'time','publication','counts','history','pair_history','lifecycle_counts','providers','regions'}
    keys(obj, base | METRICS.keys() | {'client_coverage','qualification_observed_at','cycle','comparison','comparison_observed_at','last_provider_audit','engine_history_observed_at','coverage_candidate_observed_at','coverage_candidate_total','client_tls_audit','workflow_schedule','security_audit'}, base)
    if 'workflow_schedule' in obj: validate_timeline(obj['workflow_schedule'])
    if 'security_audit' in obj:
        validate_security_audit(obj['security_audit'])
        need(obj['security_audit']['total']==obj.get('ip_audit_summary',{}).get('total'),'security registry count mismatch')
    if 'qualification_observed_at' in obj: timestamp(obj['qualification_observed_at'])
    if 'client_tls_audit' in obj:
        a=obj['client_tls_audit'];numbers=tuple(g+'_'+k for g in ('published','excluded') for k in ('total','selected','checked','ok','failed','certificate','timeout','network','cursor'))
        keys(a,tuple(numbers)+('started_at','finished_at','deferred_additions'),tuple(numbers)+('started_at','finished_at','deferred_additions'))
        timestamp(a['started_at']);timestamp(a['finished_at']);need(datetime.fromisoformat(a['started_at'])<=datetime.fromisoformat(a['finished_at']), 'audit time order')
        need(all(type(a[k]) is int and num(a[k]) for k in numbers), 'invalid client audit counter')
        q=obj['qualification'];d=a['deferred_additions'];need(type(d) is int and d>=0 and a['published_total']==q['working_pairs']+d and a['excluded_total']+d==q['excluded_pairs'], 'invalid client audit totals')
        for g,cap in (('published',400),('excluded',24)):
            total,selected,checked,ok,failed,cert,timeout,network,cursor=(a[g+'_'+k] for k in ('total','selected','checked','ok','failed','certificate','timeout','network','cursor'))
            need(0<=checked<=selected<=min(total,cap) and ok+failed==checked and cert+timeout+network==failed and 0<=cursor<max(1,total),'inconsistent client TLS counters')

    for key in ('comparison_observed_at','engine_history_observed_at','coverage_candidate_observed_at'):
        if key in obj:
            timestamp(obj[key]);need(datetime.fromisoformat(obj[key].replace('Z','+00:00'))<=datetime.fromisoformat(obj['time'].replace('Z','+00:00')), 'future dashboard evidence')
    if 'coverage_candidate_total' in obj: need(type(obj['coverage_candidate_total']) is int and num(obj['coverage_candidate_total']), 'invalid candidate baseline')
    if 'comparison' in obj:
        c=obj['comparison'];fields='added_pairs removed_pairs added_domains removed_domains previous_pairs previous_candidates previous_tls_sampled previous_tls_ok previous_tls_failed'
        metrics(c,fields);need(all(type(c.get(k)) is int for k in ('added_pairs','removed_pairs','added_domains','removed_domains','previous_pairs')), 'missing comparison counts')
        need(c['previous_pairs']+c['added_pairs']-c['removed_pairs']==obj['counts']['published_pairs'], 'invalid comparison totals')
        if any(k in c for k in ('previous_tls_sampled','previous_tls_ok','previous_tls_failed')): need(all(type(c.get(k)) is int for k in ('previous_tls_sampled','previous_tls_ok','previous_tls_failed')) and c['previous_tls_ok']+c['previous_tls_failed']==c['previous_tls_sampled'], 'invalid comparison TLS totals')
    if 'last_provider_audit' in obj:
        keys(obj['last_provider_audit'], ('abuseipdb','virustotal','threatfox'))
        for row in obj['last_provider_audit'].values():
            keys(row, ('time','checked','total','signals','requests','errors'), ('time','checked','total','signals','requests','errors'))
            timestamp(row['time']);metrics({k:v for k,v in row.items() if k!='time'}, 'checked total signals requests errors')
            need(type(row['checked']) is int and row['checked']>0 and type(row['total']) is int and row['checked']<=row['total'] and type(row['requests']) is int and row['checked']<=row['requests'], 'invalid last provider count')
            need(datetime.fromisoformat(row['time'].replace('Z','+00:00'))<=datetime.fromisoformat(obj['time'].replace('Z','+00:00')), 'future provider audit')

    if 'cycle' in obj:
        cycle=obj['cycle'];keys(cycle, ('started_at','prepared_at','trigger','run_id'), ('started_at','prepared_at','trigger','run_id'))
        timestamp(cycle['started_at']);timestamp(cycle['prepared_at'])
        need(cycle['trigger'] in ('schedule','workflow_dispatch','push') and type(cycle['run_id']) is str and re.fullmatch(r'[1-9][0-9]{0,19}-[1-9][0-9]{0,8}',cycle['run_id']), 'invalid cycle identity')
        need(datetime.fromisoformat(cycle['started_at'].replace('Z','+00:00'))<=datetime.fromisoformat(cycle['prepared_at'].replace('Z','+00:00')), 'cycle time order')
    if 'client_coverage' in obj:
        rows=obj['client_coverage'];need(type(rows) is list and len(rows)==len(SERVICE_CARDS), 'client coverage rows')
        names=set();q=obj.get('qualification',{})
        for row in rows:
            keys(row, ('name','published_pairs','candidate_pairs','published_domains','candidate_domains'), ('name','published_pairs','candidate_pairs','published_domains','candidate_domains'))
            name=row['name'];need(type(name) is str and name in SERVICE_CARDS and name not in names, 'client coverage name');names.add(name)
            nums=(row['published_pairs'],row['published_domains'],row['candidate_pairs'],row['candidate_domains'])
            need(type(nums[0]) is int and nums[0]>=0 and all(v is None or type(v) is int and 0<=v<=10**12 for v in nums), 'client coverage counters')
            if nums[1] is not None: need(nums[1]<=nums[0], 'client coverage domain count')
            if nums[2] is not None: need(nums[0]<=nums[2] and (nums[3] is None or type(nums[3]) is int and nums[3]<=nums[2]), 'client candidate mismatches')
        need(rows[-1]['name']==OTHER and sum(r['published_pairs'] for r in rows)==q.get('working_pairs'), 'client coverage total')
        need(all(r['candidate_pairs'] is None for r in rows) or all(r['candidate_pairs'] is not None for r in rows) and sum(r['candidate_pairs'] for r in rows)==obj.get('coverage_candidate_total',q.get('candidate_pairs')), 'client candidate total')
        need('qualification_observed_at' in obj, 'missing qualification evidence date')
    timestamp(obj['time'])
    need(obj['publication'] in ('publish','hold','unknown'), 'bad publication status')
    for section, fields in METRICS.items():
        if section in obj:
            metrics(obj[section], fields)
    need(type(history) is list and len(history) <= 2000 and history == obj['history'], 'history mismatch')
    for row in history:
        keys(row, ('time','records','quarantined','checked_pairs','successful_pairs','stale_pairs','candidate_pairs','excluded_pairs','tls_sampled','tls_ok','tls_failed','new_quarantined','security_total','security_full','security_partial','security_unchecked','client_checked','client_ok','client_failed','client_excluded_checked','client_excluded_ok','client_excluded_failed','security_signals_current','security_signals_active','security_signals_historical'), ('time',))
        timestamp(row['time'])
        metrics({k:v for k,v in row.items() if k != 'time'}, 'records quarantined checked_pairs successful_pairs stale_pairs candidate_pairs excluded_pairs tls_sampled tls_ok tls_failed new_quarantined security_total security_full security_partial security_unchecked client_checked client_ok client_failed client_excluded_checked client_excluded_ok client_excluded_failed security_signals_current security_signals_active security_signals_historical')
        for prefix in ('client','client_excluded'):
            if any(prefix+'_'+k in row for k in ('checked','ok','failed')): need(all(type(row.get(prefix+'_'+k)) is int for k in ('checked','ok','failed')) and row[prefix+'_ok']+row[prefix+'_failed']==row[prefix+'_checked'], 'history client TLS counters')
        if any(k in row for k in ('security_total','security_full','security_partial','security_unchecked')): need(all(type(row.get(k)) is int for k in ('security_total','security_full','security_partial','security_unchecked')) and row['security_full']+row['security_partial']+row['security_unchecked']==row['security_total'], 'history security totals')
        if 'candidate_pairs' in row: need(type(row.get('records')) is int and type(row.get('excluded_pairs')) is int and row['records']+row['excluded_pairs']==row['candidate_pairs'], 'history candidate totals')
        if any(k in row for k in ('tls_sampled','tls_ok','tls_failed')): need(all(type(row.get(k)) is int for k in ('tls_sampled','tls_ok','tls_failed')) and row['tls_ok']+row['tls_failed']==row['tls_sampled'], 'history TLS totals')
    for row in history:
        if any(k in row for k in ('checked_pairs','successful_pairs','stale_pairs')):
            vals = [row.get(k) for k in ('records','checked_pairs','successful_pairs','stale_pairs')]
            need(all(type(v) is int and v >= 0 for v in vals), 'incomplete history coverage')
            total, checked, successful, stale = vals
            need(successful <= checked <= total and stale <= checked, 'inconsistent history coverage')
    audit = obj.get('ip_audit_summary',{})
    current = ('current_full','current_partial','current_unchecked')
    if any(k in audit for k in current):
        need(all(type(audit.get(k)) is int for k in current) and sum(audit[k] for k in current) == audit.get('total'), 'inconsistent current audit')
        categories=('fresh','stale','partial','unknown')
        need(all(type(audit.get(k)) is int for k in categories) and sum(audit[k] for k in categories) == audit.get('total'), 'inconsistent retained audit')
    require_rows = obj['pair_history']
    need(type(require_rows) is list and len(require_rows) <= len(SERVICES), 'service count')
    seen = set()
    for row in require_rows:
        need(type(row) is dict and type(row.get('name')) is str and row['name'] in SERVICES - seen, 'invalid service')
        seen.add(row['name'])
        metrics({k:v for k,v in row.items() if k != 'name'}, 'total ok single repeated unknown stale success_percent coverage_percent')
    keys(obj['providers'], PROVIDERS)
    for data in obj['providers'].values():
        need(type(data) is dict and data.get('status') in ('queried','partial','not_configured','error','rate_limited','not_queried','unknown'), 'invalid provider')
        metrics({k:v for k,v in data.items() if k!='status'}, 'requests retained_requests retained_alerts errors rate_limited observed unknown rpki_valid rpki_invalid checked_current alerts_current')
    for provider,data in obj['providers'].items():
        if 'checked_current' in data:
            need(type(data['checked_current']) is int and data['checked_current'] <= data.get('requests',0), 'provider coverage exceeds requests')
        if 'alerts_current' in data:
            need(type(data['alerts_current']) is int and data['alerts_current'] <= (audit.get('total') or 0), 'provider alert count exceeds registry')
    keys(obj['regions'], ('russia','belarus'), ('russia','belarus'))
    for data in obj['regions'].values():
        keys(data, ('configured',), ('configured',))
        need(type(data['configured']) is bool, 'invalid region')

DATE = r'[0-9]{2}\.[0-9]{2}\.[0-9]{4}, [0-9]{2}:[0-9]{2} \(UTC\+3\)'
N = r'(?:[0-9]{1,12}(?:\.[0-9]{1,6})?|—|None)'
SVG_VARIABLE = [
    '#/# · #% · #/#', 'Измерено # / # сочетаний сервис/IP\\. Не оценка доступности всех доменов\\.',
    DATE, 'Последний запуск: '+DATE, r'Публикация: (?:hold|publish|unknown) \(не SLA\)',
    'Доменов: # · Правил: #', 'Выборка по 1 домену на IP · проверено: # из #',
    'Выборка GitHub Runner · # адресов', '# / #', '#', '#/#', '#% · #/# · #', '— · #/# · #',
    'актуально · #%', 'Запросов за запуск: #', 'Сигналы: # · Ошибки: # · 429: #',
    '#/# · #% актуально', 'Риск: #  ·  Устарело: #  ·  Частично: #  ·  Не проверено: #',
    r'[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,6})?(?:Z|[+-][0-9:]{0,5})?',
    r'Актуальность · до 36 часов\. Нет IOC ≠ гарантированно безопасен\. Последний подтверждённый аудит: (?:нет данных|'+DATE+')',
]
SVG_VAR_RE = re.compile('|'.join('(?:'+v.replace('#', N)+')' for v in SVG_VARIABLE))
SG = '{http://www.w3.org/2000/svg}'
OTHER_ARIA = {'coverage': {'Coverage unavailable','Service per IP TLS measurement coverage'},'registry': {'IP audit awaiting data'}, 'history': {'History unavailable'}}
TAG = set('svg defs linearGradient radialGradient stop rect circle g path ellipse text polyline'.split())
NUM_ATTR = set('width height x x1 x2 y y1 y2 rx ry r cx cy font-size stroke-width offset stop-opacity opacity letter-spacing'.split())
IDS = {'bg','accent','glow','ti-bg'}
ATTR = {
    'viewBox': r'[0-9 .-]{1,80}', 'transform': r'(?:rotate|translate)\([0-9 .,-]{1,50}\)',
    'd': r'[MmLlHhVvCcSsQqTtAaZz0-9 .,%-]{1,4000}', 'points': r'[0-9 ,.-]{1,8000}',
    'stroke-dasharray': r'[0-9 .]{1,30}', 'font-family': r'(?:system-ui,)?Arial,sans-serif',
    'font-weight': r'(?:bold|[1-9]00)', 'text-anchor': r'(?:start|middle|end)',
    'stroke-linecap': r'round', 'stroke-linejoin': r'round', 'role': r'img',
}
def validate_svg(path):
    raw = path.read_text(encoding='utf-8')
    need(not re.search(r'<[?!]|&#|[\x00-\x08]',raw), 'unexpected SVG declaration')
    need(len(re.findall(r'\bxmlns(?=[\s=:])',raw)) == 1 and 'xmlns="http://www.w3.org/2000/svg"' in raw, 'unexpected SVG namespace')
    root = ET.fromstring(raw)
    need(root.tag == SG+'svg' and root.get('aria-label') in {SVG_LABELS[path.stem]} | OTHER_ARIA.get(path.stem,set()), 'unexpected chart')
    for el in root.iter():
        need(el.tag.startswith(SG) and el.tag[len(SG):] in TAG, 'unexpected SVG element')
        for k,v in el.attrib.items():
            if k in NUM_ATTR:
                ok = re.fullmatch(r'-?(?:[0-9]{1,7}(?:\.[0-9]{1,8})?|\.[0-9]{1,8})%?', v)
            elif k in ('fill','stroke','stop-color'):
                ok = re.fullmatch(r'#[0-9a-fA-F]{3}(?:[0-9a-fA-F]{3})?|none', v) or v in {'url(#'+x+')' for x in IDS}
            elif k == 'id': ok = v in IDS
            elif k == 'aria-label': ok = el is root
            else: ok = k in ATTR and re.fullmatch(ATTR[k], v)
            need(ok, 'unexpected SVG attribute')
        need(not (el.tail or '').strip(), 'unexpected SVG tail')
        text = (el.text or '').strip()
        need(not text or (el.tag == SG+'text' and (text in SVG_TEXT or SVG_VAR_RE.fullmatch(text))), 'unexpected SVG text')

def validate_readme(text, dashboard, rotation):
    need(text == render_readme(dashboard), 'unexpected README text')

def file_sha(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()

def validate(root, run_id, policy=None, require_qualified=False):
    root = Path(root)
    need(root.is_dir() and not root.is_symlink() and re.fullmatch(r'[1-9][0-9]{0,19}-[1-9][0-9]{0,8}',run_id), 'invalid input')
    actual = set()
    for p in root.rglob('*'):
        name = p.relative_to(root).as_posix()
        st = p.lstat()
        if stat.S_ISDIR(st.st_mode):
            need(name in {'monitoring','lists'}, 'unexpected release directory')
        else:
            need(stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and name in QUALIFIED_FILES, 'unexpected release member')
            limit = 160_000_000 if name == 'state.tar.gz.enc' else 8_000_000 if name.startswith('lists/') else 1_000_000
            need(0 < st.st_size <= limit, 'invalid file size')
            actual.add(name)
    qualified = actual == QUALIFIED_FILES
    need(qualified or (not require_qualified and actual == FILES), 'incomplete release')
    allowed = QUALIFIED_FILES if qualified else FILES
    m = jread(root/'publication.json')
    mf = {'status','changed','domains','pairs','revision','run_id','files'}
    keys(m, mf, mf)
    need(m['run_id']==run_id and m['status'] in ('publish','hold') and type(m['changed']) is bool and re.fullmatch(r'[0-9a-f]{16}',m['revision']), 'invalid release identity')
    need(m['status'] != 'hold' or not m['changed'], 'HOLD cannot change feed')
    need(all(type(m[k]) is int and 0 < m[k] <= 1_000_000 for k in ('domains','pairs')), 'invalid release counts')
    keys(m['files'], allowed-{'publication.json'}, allowed-{'publication.json'})
    for k,digest in m['files'].items():
        need(file_sha(root/k)==digest, 'release hash mismatch')
    state = root/'state.tar.gz.enc'
    header = b'DNSAI1:state:'
    with state.open('rb') as stream:
        need(state.stat().st_size>len(header)+12+16 and stream.read(len(header))==header, 'invalid state envelope')
    need((root/'state.tar.gz.enc.sha256').read_bytes() == (m['files']['state.tar.gz.enc']+'  state.tar.gz.enc\n').encode('ascii'), 'checksum manifest mismatch')
    dashboard = jread(root/'monitoring/latest.json')
    validate_dashboard(dashboard, jread(root/'monitoring/history.json'))
    if 'cycle' in dashboard: need(dashboard['cycle']['run_id']==m['run_id'], 'cycle and manifest identity mismatch')
    need((dashboard['publication'],dashboard['counts']['published_domains'],dashboard['counts']['published_pairs'])==(m['status'],m['domains'],m['pairs']), 'published totals disagree')
    rotation = jread(root/'monitoring/candidate-rotation.json')
    keys(rotation, ROTATION, ('observed_events','candidate_transitions'))
    need(all(type(v) is int and num(v) for v in rotation.values()), 'unexpected rotation metric')
    for name in CHARTS - {'hero', 'coverage', 'reputation', 'registry', 'history', 'status'}: validate_svg(root/('monitoring/'+name+'.svg'))
    if not qualified: validate_svg(root/'monitoring/status.svg')
    validate_readme((root/'README.md').read_text(encoding='utf-8'), dashboard, rotation)
    pairs = validate_feeds(root, m)
    if 'security_audit' in dashboard:
        need(dashboard['security_audit']['published_total']==len({ip for ip,_ in pairs}),'published security IP count mismatch')
    if qualified:
        q=dashboard.get('qualification',{})
        need(set(q)==set(METRICS['qualification'].split()) and all(type(v) is int and v>=0 for v in q.values()), 'qualification counters')
        need(q['working_pairs']==m['pairs'] and q['working_pairs']+q['excluded_pairs']==q['candidate_pairs'] and q['candidate_domains']==m['domains']+q['uncovered_domains'], 'qualification totals')
        engine=jread(root/CONTINUITY)
        keys(engine, ('run_id','status','pairs','domains','revision','files'), ('run_id','status','pairs','domains','revision','files'))
        need(engine['run_id']==m['run_id'] and engine['status'] in ('publish','hold') and engine['pairs']==q['candidate_pairs'] and engine['domains']==q['candidate_domains'] and re.fullmatch(r'[0-9a-f]{16}',engine['revision']), 'engine continuity')
        keys(engine['files'],('hosts','adguard.txt'),('hosts','adguard.txt'))
        need(all(type(v) is str and re.fullmatch(r'[0-9a-f]{64}',v) for v in engine['files'].values()), 'engine continuity hashes')
        if policy is not None: need(pairs<=read_policy(policy), 'unqualified published pair')
        elif require_qualified: raise ValueError('missing qualification policy')
        need((root/'monitoring/status.svg').read_text(encoding='utf-8')==render_status(dashboard), 'qualification status chart mismatch')
    need((root/'monitoring/history.svg').read_text(encoding='utf-8') == render_history(dashboard), 'history chart mismatch')
    for name in ('reputation','registry'):
        need((root/('monitoring/'+name+'.svg')).read_text(encoding='utf-8') == render_audit(dashboard,name), 'audit chart mismatch')
    chart = render_client_coverage(dashboard) if 'client_coverage' in dashboard else render_coverage(dashboard['pair_history'], pairs)
    for name in ('coverage.svg','hero.svg'):
        need((root/'monitoring'/name).read_text(encoding='utf-8') == chart, 'coverage chart mismatch')

def validate_feeds(root, m):
    fields = []
    for name, prefix in [('hosts','#'),('adguard.txt','!')]:
        out = set()
        for line in (root/'lists'/name).read_text(encoding='ascii').splitlines():
            if not line: continue
            if line.startswith(prefix):
                need(valid_comment(line[1:].strip(),m), 'unexpected feed header')
                continue
            if prefix == '#':
                pair = line.split()
                need(len(pair)==2,'invalid hosts entry')
                value,domain = pair
            else:
                hit = re.fullmatch(r'\|\|([^ \t^]+)\^\$dnsrewrite=NOERROR;(A|AAAA);([^ \t]+)',line)
                need(hit,'invalid DNS rewrite')
                domain,kind,value = hit.groups()
            addr = ipaddress.ip_address(value)
            need(addr.is_global and not addr.is_multicast and '%' not in value, 'invalid DNS address')
            need(len(domain)<=253 and re.fullmatch(r'(?i:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+)',domain), 'invalid DNS name')
            if prefix=='!': need(kind==('AAAA' if addr.version==6 else 'A'), 'invalid DNS type')
            entry = (value,domain)
            need(entry not in out, 'duplicate feed entry')
            out.add(entry)
        fields.append(out)
    need(fields[0] == fields[1] and len(fields[0])==m['pairs'] and len({d for _,d in fields[0]})==m['domains'], 'feeds disagree')
    ordered = '\n'.join(sorted(ip+' '+d for ip,d in fields[0]))+'\n'
    need(hashlib.sha256(ordered.encode('ascii')).hexdigest()[:16] == m['revision'], 'revision mismatch')
    return fields[0]

def valid_comment(line, manifest):
    if line in {'','='*72,'DNS-AI | Hosts DNS Rules','DNS-AI | AdGuard DNS Rules',
        'Description: Validated domain-to-IP mappings in standard hosts format.',
        'Description: Validated DNS rewrite rules for AdGuard-compatible filters.',
        'Adaptive availability monitoring and IP reputation checks.','Availability may vary by network and region.',
        'Windows: after updating the system hosts file, open Command Prompt',
        'as administrator and run the following command to clear the DNS cache:', 'ipconfig /flushdns',
        'Status: '+manifest['status'].upper(),'Content revision: '+manifest['revision'],'Run ID: '+manifest['run_id'],
        'Domains: '+str(manifest['domains']), 'DNS records: '+str(manifest['pairs'])}: return True
    return re.fullmatch(r'Version: [0-9]{4}\.[0-9]{1,2}|Unique IPs: (?:[1-9]|10)|(?:Generated|Last check|Last successful check|Last DNS change): (?:unknown|[0-9]{2}\.[0-9]{2}\.[0-9]{4} [0-9:]{8} \(UTC\+3\))',line)

if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--root',type=Path,required=True)
    parser.add_argument('--run-id',required=True)
    parser.add_argument('--qualification-policy',type=Path)
    parser.add_argument('--require-qualified',action='store_true')
    args = parser.parse_args()
    try:
        validate(args.root,args.run_id,args.qualification_policy,args.require_qualified)
    except (ValueError,TypeError,KeyError,OSError,ET.ParseError,RecursionError):
        parser.exit(1,'Public release validation failed; contents withheld.\n')
    print('Public release validated.')

