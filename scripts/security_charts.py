"""Deterministic SVGs containing only public aggregate security facts."""
from datetime import datetime, timedelta, timezone
from html import escape

NAMES={'abuseipdb':'AbuseIPDB','virustotal':'VirusTotal','threatfox':'ThreatFox','ripestat':'RIPEstat / RPKI'}
STATUS={'not_configured':'Не настроен','no_requests':'Нет запросов','partial':'Частичный','rate_limited':'Лимит','complete':'Полный','error':'Ошибка'}
TIMEZONE=timezone(timedelta(hours=3))


def date(value):
    return datetime.fromisoformat(value).astimezone(TIMEZONE).strftime('%d.%m.%Y %H:%M UTC+3') if value else '—'


def text(parts,x,y,value,size=17,color='#e1edf9',bold=False):
    parts.append(f'<text x="{x}" y="{y}" font-size="{size}" fill="{color}" font-weight="{"bold" if bold else "400"}">{escape(str(value))}</text>')


def rect(parts,x,y,width,height,color):
    parts.append(f'<rect x="{x}" y="{y}" width="{width}" height="{height}" rx="7" fill="{color}"/>')


def render_security(audit, which):
    total=audit['total']; published=audit['published_total']
    label = 'IP provider reputation observations' if which=='reputation' else 'IP registry and audit evidence'
    height=470 if which=='reputation' else 490
    parts=[f'<svg xmlns="http://www.w3.org/2000/svg" width="960" height="{height}" viewBox="0 0 960 {height}" role="img" aria-label="{label}">','<rect width="960" height="'+str(height)+'" rx="16" fill="#142137"/>','<g font-family="Arial,sans-serif">']
    names=list(NAMES)
    if which=='reputation':
        text(parts,24,43,'Источники · текущие запросы',28,bold=True)
        for x,label in ((24,'Источник'),(236,'Проверено'),(370,'Запросы'),(477,'Ошибки'),(578,'Лимит'),(655,'Без результата'),(827,'Сигналы')):
            text(parts,x,82,label,15,'#a7bdd3',True)
        for i,k in enumerate(names):
            r=audit['sources'][k]; y=104+i*68
            rect(parts,16,y,928,60,'#192b41')
            text(parts,24,y+23,NAMES[k],18,bold=True)
            text(parts,24,y+46,STATUS[r['status']],15,'#f7c66b' if r['status']!='complete' else '#5ed5bc')
            for x,v in ((236,f"{r['checked_current']} / {total}"),(370,r['requests']),(477,r['errors']),(578,r['rate_limited']),(655,r['unconfirmed']),(827,r['signals_current'])):
                text(parts,x,y+34,v,21,bold=True)
        text(parts,24,406,'Без результата: запрос без доказанного успеха или ошибки.',16,'#a7bdd3')
        text(parts,24,432,'RPKI: неизвестный статус · '+str(audit['sources']['ripestat']['unknown_current']),16,'#a7bdd3')
        text(parts,24,456,'Сигналы источников не равны подтверждённой угрозе.',16,'#a7bdd3')
    elif which=='registry':
        text(parts,24,42,'Накопленный аудит · уникальные IP',27,bold=True)
        text(parts,24,68,f'Реестр: {total} · опубликовано: {published}',18,'#bfd1e4')
        labels=((24,'Источник'),(220,'Актуально'),(335,'Устарело'),(438,'Нет проверки'),(582,'Опубликовано'),(745,'Активные / история'))
        for x,label in labels: text(parts,x,101,label,15,'#a7bdd3',True)
        for i,k in enumerate(names):
            r=audit['sources'][k]; y=120+i*54
            rect(parts,16,y,928,48,'#192b41')
            text(parts,24,y+30,NAMES[k],18,bold=True)
            for x,v in ((220,f"{r['fresh']} / {total}"),(335,r['stale']),(438,r['never_checked']),(582,f"{r['published_fresh']} / {published}"),(745,f"{r['signals_active']} / {r['signals_historical']}")):
                text(parts,x,y+30,v,20,bold=True)
        for i,(k,label) in enumerate((('last_full_attempt','Последняя попытка полного аудита'),('last_full_reputation','Последний полный аудит 3 баз'),('last_full_audit','Последний полный аудит 4 источников'))):
            row=audit[k]
            text(parts,24,355+i*28,label,16,'#bfd1e4')
            text(parts,425,355+i*28,date(row['time']) if row else '—',17,'#e1edf9',True)
            if row: text(parts,720,355+i*28,f"{row['total']} IP",16,'#e1edf9')
        text(parts,24,457,'Актуальность: 36 часов. Нет сигнала ≠ гарантия безопасности.',16,'#a7bdd3')
        text(parts,24,479,'RPKI: неизвестный актуальный статус · '+str(audit['sources']['ripestat']['unknown_fresh']),16,'#a7bdd3')
    else:
        raise ValueError('Unknown security chart')
    return ''.join(parts)+'</g></svg>\n'
