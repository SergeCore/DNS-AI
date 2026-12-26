"""Public aggregate evidence. No network calls, addresses, tokens or promotion decisions."""
from datetime import datetime

PROVIDERS=('abuseipdb','virustotal','threatfox')


def history_evidence(metrics):
    row={}
    audit=metrics.get('existing_audit',{})
    if all(type(audit.get(k)) is int for k in ('sampled','tls_ok','tls_failed')) and audit['sampled']==audit['tls_ok']+audit['tls_failed']:
        row.update(tls_sampled=audit['sampled'],tls_ok=audit['tls_ok'],tls_failed=audit['tls_failed'])
    registry=metrics.get('ip_audit_summary',{})
    keys=('total','current_full','current_partial','current_unchecked')
    if all(type(registry.get(k)) is int for k in keys) and sum(registry[k] for k in keys[1:])==registry['total']:
        row.update(security_total=registry['total'],security_full=registry['current_full'],security_partial=registry['current_partial'],security_unchecked=registry['current_unchecked'])
    security=metrics.get('security_audit',{})
    for k in ('signals_current','signals_active','signals_historical'):
        if type(security.get(k)) is int:
            row['security_'+k]=security[k]
    return row


def add_observatory(metrics, prior, working, previous):
    prior=prior or {}
    metrics['engine_history_observed_at']=metrics['time']
    metrics['coverage_candidate_observed_at']=metrics['time']
    metrics['coverage_candidate_total']=metrics['qualification']['candidate_pairs']
    q=prior.get('qualification',{})
    c={'added_pairs':len(working-previous),'removed_pairs':len(previous-working),
       'added_domains':len({d for _,d in working}-{d for _,d in previous}),
       'removed_domains':len({d for _,d in previous}-{d for _,d in working}),
       'previous_pairs':len(previous)}
    if type(q.get('candidate_pairs')) is int:c['previous_candidates']=q['candidate_pairs']
    historic=prior.get('existing_audit',{})
    if all(type(historic.get(k)) is int for k in ('sampled','tls_ok','tls_failed')) and historic['sampled']==historic['tls_ok']+historic['tls_failed']:
        c.update(previous_tls_sampled=historic['sampled'],previous_tls_ok=historic['tls_ok'],previous_tls_failed=historic['tls_failed'])
    if prior.get('time'):metrics['comparison_observed_at']=prior['time']
    metrics['comparison']=c
    # Carry only actual last provider results. A zero-query current cycle must
    # not erase a valid historical observation or imply a fresh clean result.
    retained={}
    for key in PROVIDERS:
        old=prior.get('last_provider_audit',{}).get(key)
        if old:retained[key]=dict(old)
        for snapshot in (prior,metrics):
            value=snapshot.get('providers',{}).get(key,{})
            checked=value.get('checked_current')
            total=snapshot.get('ip_audit_summary',{}).get('total')
            if type(checked) is int and checked>0 and type(total) is int and checked<=total:
                # Do not let a newer partial sample erase a full snapshot.
                old=retained.get(key)
                if old and old['checked']==old['total'] and checked!=total:
                    continue
                retained[key]={'time':snapshot['time'],'checked':checked,'total':total,
                               'signals':value.get('alerts_current'), 'requests':value.get('requests'),
                               'errors':value.get('errors')}
    metrics['last_provider_audit']=retained
    if metrics.get('history'):metrics['history'][-1].update(history_evidence(metrics))
    return metrics
