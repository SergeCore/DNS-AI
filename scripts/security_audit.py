"""Monitoring-only evidence ledger, encrypted with existing runtime state.

Only success sets and explicit signals from engine diagnostics are evidence.
Legacy aggregate errors cannot identify the failed IP; never infer its result.
"""
import argparse
import ipaddress
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

PROVIDERS = ('abuseipdb', 'virustotal', 'threatfox', 'ripestat')
FRESHNESS = timedelta(hours=36)


def timestamp(value):
    point = datetime.fromisoformat(value)
    if point.tzinfo is None:
        raise ValueError('Missing security timestamp timezone')
    return point


def number(value):
    if type(value) is not int or value < 0:
        raise ValueError('Invalid audit counter')
    return value


def addresses(values):
    result = set()
    for value in values:
        addr = ipaddress.ip_address(value)
        if str(addr) != value or not addr.is_global or addr.is_multicast:
            raise ValueError('Invalid audit address')
        result.add(value)
    return result


def hosts_ips(path):
    return addresses(line.split()[0] for line in path.read_text(encoding='ascii').splitlines()
                     if line.strip() and not line.lstrip().startswith('#'))


def prioritize(registry, published):
    # Keep candidate and retained classes exactly as dictated by the compiled
    # engine. Prioritize client IPs within the retained daily sweep.
    registry['tracked_ips'] = sorted(registry['tracked_ips'], key=lambda ip: ip not in published)
    return registry


def _previous(previous, inventory, now):
    if previous is None:
        return {ip:{} for ip in inventory}
    if previous.get('schema_version') != 1 or timestamp(previous['time']) > now:
        raise ValueError('Invalid retained audit state')
    prior = previous['addresses']
    if not isinstance(prior, dict):
        raise ValueError('Invalid audit inventory history')
    rows = {ip: {} for ip in inventory | addresses(prior)}
    for ip, sources in prior.items():
        if set(sources) - set(PROVIDERS):
            raise ValueError('Unknown audit provider')
        for source, row in sources.items():
            if set(row) != {'last_success', 'result', 'last_signal'} or row['result'] not in ('signal','no_signal','unknown'):
                raise ValueError('Invalid retained provider observation')
            success = timestamp(row['last_success'])
            if success > now or (row['last_signal'] is not None and timestamp(row['last_signal']) > success):
                raise ValueError('Future security observation')
            rows[ip][source] = dict(row)
    return rows


def _cycle(reputation, ripe, inventory):
    diagnostics = reputation['diagnostics']
    checked = diagnostics['checked_ips']
    enabled = set(diagnostics['providers_enabled'])
    if enabled - set(PROVIDERS[:3]):
        raise ValueError('Unknown reputation provider')
    current = {}
    for provider in PROVIDERS[:3]:
        success = addresses(checked.get(provider, []))
        if not success <= inventory:
            raise ValueError('Provider evidence outside registry')
        signals = {row['ip'] for row in reputation.get('observations', []) + reputation.get('retained_observations', [])
                   if row.get('source') == provider and row.get('verdict') == 'malicious'}
        if not signals <= success:
            raise ValueError('Signal without successful observation')
        requests = number(diagnostics['provider_requests'].get(provider, 0))
        errors = number(diagnostics['provider_errors_by_provider'].get(provider, 0))
        limited = number(diagnostics['provider_rate_limited'].get(provider, 0))
        if len(success)+errors > requests or limited > errors or (provider not in enabled and requests):
            raise ValueError('Inconsistent reputation counters')
        current[provider] = {'enabled':provider in enabled, 'requests':requests, 'errors':errors,
                             'rate_limited':limited, 'success':sorted(success),
                             'signals':sorted(signals), 'unknown':[]}
    results = ripe.get('results', [])
    seen, success, signals, unknown = set(), set(), set(), set()
    errors = limited = 0
    for row in results:
        ip = row['ip']
        if ip not in inventory or ip in seen:
            raise ValueError('Invalid RIPEstat coverage')
        seen.add(ip)
        if row.get('status') == 'observed' and row.get('rpki_status') in ('valid','invalid','unknown'):
            success.add(ip)
            if row['rpki_status']=='invalid': signals.add(ip)
            if row['rpki_status']=='unknown': unknown.add(ip)
        elif row.get('status') in ('error','rate_limited') or row.get('reason')=='Infrastructure intelligence unavailable or malformed':
            errors += 1
            limited += int(row.get('status')=='rate_limited')
    current['ripestat'] = {'enabled':True, 'requests':len(seen), 'errors':errors, 'rate_limited':limited,
                           'success':sorted(success), 'signals':sorted(signals), 'unknown':sorted(unknown)}
    return current


def update(previous, inventory, reputation, ripe, now, requested_full=False):
    if now.tzinfo is None:
        raise ValueError('Missing security clock')
    inventory = addresses(inventory)
    rows = _previous(previous, inventory, now)
    current = _cycle(reputation, ripe, inventory)
    stamp = now.astimezone(timezone.utc).isoformat()
    for provider, cycle in current.items():
        signals, unknown = set(cycle['signals']), set(cycle['unknown'])
        for ip in cycle['success']:
            old = rows[ip].get(provider, {})
            result = 'signal' if ip in signals else 'unknown' if ip in unknown else 'no_signal'
            rows[ip][provider] = {'last_success':stamp,'result':result,
                                  'last_signal':stamp if result=='signal' else old.get('last_signal')}
    state = {'schema_version':1,'time':stamp,'requested_full':bool(requested_full),
             'addresses':rows,'inventory':sorted(inventory),'current':current}
    observation = {'time':stamp,'total':len(inventory)}
    for key in ('last_full_attempt','last_full_reputation','last_full_audit'):
        state[key] = (previous or {}).get(key)
    if requested_full:
        state['last_full_attempt'] = observation
    complete = {p for p,cycle in current.items() if inventory and set(cycle['success'])==inventory}
    if set(PROVIDERS[:3]) <= complete:
        state['last_full_reputation'] = observation
    if set(PROVIDERS) <= complete:
        state['last_full_audit'] = observation
    return state


def summarize(state, published):
    all_rows = state['addresses']
    inventory = set(state.get('inventory', all_rows))
    rows = {ip:all_rows[ip] for ip in inventory}
    if not published <= inventory:
        raise ValueError('Published audit address outside registry')
    now = timestamp(state['time'])
    result = {k:state[k] for k in ('time','requested_full','last_full_attempt','last_full_reputation','last_full_audit')}
    result.update(total=len(rows),published_total=len(published),sources={})
    all_current, all_active, all_historical = set(), set(), set()
    for provider in PROVIDERS:
        cycle = state['current'][provider]
        success, signals, unknown = (set(cycle[k]) for k in ('success','signals','unknown'))
        fresh, stale, active, past, unknown_fresh = set(), set(), set(), set(), set()
        latest = None
        for ip, sources in rows.items():
            row = sources.get(provider)
            if row is None:
                continue
            point = timestamp(row['last_success'])
            latest = max(point,latest) if latest is not None else point
            (fresh if now-point <= FRESHNESS else stale).add(ip)
            if ip in fresh:
                if row['result']=='signal': active.add(ip)
                if row['result']=='unknown': unknown_fresh.add(ip)
            if row['last_signal'] is not None:
                past.add(ip)
        never = inventory-fresh-stale
        requests,errors,limited = (cycle[k] for k in ('requests','errors','rate_limited'))
        status = ('not_configured' if not cycle['enabled'] else 'rate_limited' if limited else
                  'no_requests' if not requests else 'error' if errors==requests else
                  'complete' if inventory and success==inventory else 'partial')
        val = dict(status=status,requests=requests,errors=errors,rate_limited=limited,
                   checked_current=len(success),signals_current=len(signals),unknown_current=len(unknown),
                   unconfirmed=requests-errors-len(success),fresh=len(fresh),stale=len(stale),never_checked=len(never),
                   published_checked_current=len(success & published),published_fresh=len(fresh & published),
                   published_stale=len(stale & published),published_never_checked=len(never & published),
                   signals_active=len(active),signals_historical=len(past-active),unknown_fresh=len(unknown_fresh),
                   last_success=latest.isoformat() if latest is not None else None)
        result['sources'][provider] = val
        all_current |= signals; all_active |= active; all_historical |= past
    result.update(signals_current=len(all_current), signals_active=len(all_active),signals_historical=len(all_historical-all_active))
    return result


def should_request_full(previous, now, scheduled):
    """Recover a missed daily trigger on the next regular cycle, at most
    once per 24h outside the explicitly scheduled/manual full audit."""
    if scheduled:
        return True
    attempt=(previous or {}).get('last_full_attempt')
    return attempt is None or now-timestamp(attempt['time'])>=timedelta(hours=24)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('command', choices=['prioritize'])
    parser.add_argument('--registry',type=Path,required=True)
    parser.add_argument('--published',type=Path,required=True)
    a=parser.parse_args()
    registry=json.loads(a.registry.read_text(encoding='utf-8'))
    prioritize(registry,hosts_ips(a.published))
    a.registry.write_text(json.dumps(registry,sort_keys=True,indent=2)+'\n',encoding='utf-8')


if __name__=='__main__':
    main()
