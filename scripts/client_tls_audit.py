"""Bounded certificate-validated TLS diagnostics; never admit or retire a mapping.

Only already screened engine candidates are eligible. No HTTP, redirect,
credential, token, or payload is sent, and only aggregate counters are returned.
"""
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import ipaddress
import re
import socket
import ssl
import time

MAX_PUBLISHED = 400
MAX_EXCLUDED = 24
TIMEOUT = 4.0
DEADLINE_SECONDS = 600
WORKERS = 8
MIN_INTERVAL = .15
OUTCOMES = ('ok','certificate','timeout','network')
DOMAIN = re.compile(r'(?i:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+)')


def valid_pair(pair):
    ip,domain=pair
    addr=ipaddress.ip_address(ip)
    if not addr.is_global or addr.is_multicast or '%' in ip or len(domain)>253 or not DOMAIN.fullmatch(domain):
        raise ValueError('Unsafe audit mapping')


def tls_probe(pair, context):
    ip,domain=pair
    try:
        # Literal vetted address, normal certificate/hostname validation, no HTTP.
        with socket.create_connection((ip,443), timeout=TIMEOUT) as raw:
            with context.wrap_socket(raw, server_hostname=domain):
                return 'ok'
    except ssl.SSLCertVerificationError:
        return 'certificate'
    except (TimeoutError, socket.timeout):
        return 'timeout'
    except (OSError, ssl.SSLError):
        return 'network'


def rotate(pairs, cursor, limit):
    ordered=sorted(pairs,key=lambda pair:(pair[1],pair[0]))
    if not ordered:return [],0
    start=(cursor if type(cursor) is int and cursor>=0 else 0)%len(ordered)
    count=min(len(ordered),limit)
    return [ordered[(start+i)%len(ordered)] for i in range(count)],(start+count)%len(ordered)


def audit(working, candidates, prior=None, checker=tls_probe, deadline_seconds=DEADLINE_SECONDS, return_successes=False):
    if not working<=candidates or not 0<deadline_seconds<=DEADLINE_SECONDS:
        raise ValueError('Invalid audit scope')
    for pair in candidates:valid_pair(pair)
    prior=prior or {};start=datetime.now(timezone.utc);deadline=time.monotonic()+deadline_seconds
    active,_=rotate(working,prior.get('published_cursor',0),MAX_PUBLISHED)
    reserve,_=rotate(candidates-working,prior.get('excluded_cursor',0),MAX_EXCLUDED)
    context=ssl.create_default_context()
    if not context.check_hostname or context.verify_mode != ssl.CERT_REQUIRED:
        raise RuntimeError('TLS validation unavailable')
    result={'started_at':start.isoformat(),'published_total':len(working),'excluded_total':len(candidates-working),
            'published_selected':len(active),'excluded_selected':len(reserve)}
    outcomes={group:dict.fromkeys(OUTCOMES,0) for group in ('published','excluded')}
    # Process published pairs first, then the small excluded sample. One serial
    # queue for every address limits concurrency even across distinct host names.
    def run_group(pairs):
        jobs={}
        for pair in pairs:jobs.setdefault(pair[0],[]).append(pair)
        def process(items):
            counts=dict.fromkeys(OUTCOMES,0);successful=set()
            for pair in items:
                if time.monotonic()>=deadline:break
                outcome=checker(pair,context)
                if outcome not in counts:raise ValueError('Unexpected TLS audit outcome')
                counts[outcome]+=1
                if outcome=='ok':successful.add(pair)
                if time.monotonic()<deadline:time.sleep(min(MIN_INTERVAL,max(0,deadline-time.monotonic())))
            return counts,successful
        totals=dict.fromkeys(OUTCOMES,0);successful=set()
        with ThreadPoolExecutor(max_workers=WORKERS) as pool:
            for counts,ok in pool.map(process,jobs.values()):
                for key,val in counts.items():totals[key]+=val
                successful.update(ok)
        return totals,successful
    outcomes['published'],successful=run_group(active)
    if time.monotonic()<deadline:outcomes['excluded'],_=run_group(reserve)
    for group,counts in outcomes.items():
        checked=sum(counts.values());result[group+'_checked']=checked;result[group+'_failed']=checked-counts['ok']
        for key,val in counts.items():result[group+'_'+key]=val
    for group,total in (('published',len(working)),('excluded',len(candidates-working))):
        cursor=prior.get(group+'_cursor',0);cursor=cursor if type(cursor) is int and cursor>=0 else 0
        result[group+'_cursor']=(cursor+result[group+'_checked'])%max(1,total)
    result['finished_at']=datetime.now(timezone.utc).isoformat()
    return (result, successful) if return_successes else result
