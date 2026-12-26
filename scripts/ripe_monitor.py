"""Bounded, report-only RIPEstat refresh; never used in DNS admission."""
import ipaddress
import json
import time
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import build_opener, HTTPRedirectHandler, Request

MAX_IPS = 32
MAX_SECONDS = 100
LIMIT = 65536


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def fetch(endpoint, params):
    request = Request('https://stat.ripe.net/data/'+endpoint+'/data.json?'+urlencode(params),
                      headers={'Accept':'application/json','User-Agent':'DNS-AI monitoring'})
    with build_opener(NoRedirect()).open(request,timeout=3) as response:
        raw = response.read(LIMIT+1)
    if len(raw)>LIMIT:
        raise ValueError('Oversized RIPEstat response')
    obj=json.loads(raw)
    if obj.get('status')!='ok' or not isinstance(obj.get('data'),dict):
        raise ValueError('Invalid RIPEstat response')
    return obj['data']


def inspect(ip, get=fetch):
    addr=ipaddress.ip_address(ip)
    if not addr.is_global or addr.is_multicast or str(addr)!=ip:
        raise ValueError('Invalid monitoring address')
    result={'ip':ip,'status':'unknown','rpki_status':'unknown'}
    try:
        data=get('network-info',{'resource':ip})
        origins=data.get('asns')
        if not isinstance(origins,list) or len(origins)!=1:
            return result
        value=origins[0]
        if not (type(value) is int or (isinstance(value,str) and value.isascii() and value.isdecimal())):
            return result
        asn=int(value)
        prefix=ipaddress.ip_network(data['prefix'],strict=False)
        if not 1<=asn<=4294967295 or addr not in prefix:
            raise ValueError('Invalid origin')
        answer=get('rpki-validation',{'resource':str(asn),'prefix':str(prefix)})
        status=answer.get('status')
        if status in ('invalid','invalid_asn','invalid_length'):
            status='invalid'
        if status not in ('valid','invalid','unknown'):
            raise ValueError('Invalid RPKI answer')
        result.update(status='observed',rpki_status=status)
    except HTTPError as exc:
        result.update(status='rate_limited' if exc.code==429 else 'error')
    except (OSError,URLError,KeyError,ValueError,TypeError,AttributeError):
        result.update(status='error')
    return result


def supplement(report, inventory, published, get=fetch, clock=time.monotonic, sleep=time.sleep, previous=None):
    # Existing observations are retained. The bounded daily supplement never
    # overwrites a decision report or runs twice for one address in a cycle.
    results=list(report.get('results',[]))
    seen={row['ip'] for row in results}
    prior=(previous or {}).get('addresses',{})
    def priority(ip):
        checked=prior.get(ip,{}).get('ripestat',{}).get('last_success')
        return (ip not in published,checked is not None,checked or '',ip)
    selected=sorted(inventory-seen,key=priority)
    started=clock()
    for ip in selected[:max(0,MAX_IPS-len(seen))]:
        if clock()-started>=MAX_SECONDS:
            break
        row=inspect(ip,get)
        results.append(row)
        if row['status']=='rate_limited':
            break
        sleep(.25)
    return {'results':results}
