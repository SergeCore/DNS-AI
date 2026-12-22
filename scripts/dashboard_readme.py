"""Render only validated, public aggregate values and fixed local links."""
from datetime import datetime, timedelta, timezone


def render_readme(metrics):
    time = datetime.fromisoformat(metrics['time'].replace('Z', '+00:00'))
    if time.tzinfo is None:
        raise ValueError('Missing dashboard time zone')
    stamp = time.astimezone(timezone(timedelta(hours=3))).strftime('%d.%m.%Y %H:%M (UTC+3)')

    def metric(section, key):
        value = metrics.get(section, {}).get(key)
        if value is None:
            return '—'
        if type(value) is not int or value < 0:
            raise ValueError('Invalid dashboard count')
        return str(value)

    status = {'publish': 'Список проверен и опубликован',
              'hold': 'Сохранён предыдущий список'}[metrics['publication']]
    region = ' · '.join(
        name + ': ' + ('узел настроен' if metrics['regions'][key]['configured']
                       else 'нет доверенного замера')
        for name, key in [('Беларусь', 'belarus'), ('Россия', 'russia')]
    )
    q=metrics.get('qualification')
    qualification = (f"\nРабочие пары: **{metric('qualification','working_pairs')}**; кандидаты на повторную проверку: **{metric('qualification','excluded_pairs')}**. "
                     f"Домены без подтверждённой пары: **{metric('qualification','uncovered_domains')}**. "
                     "Публикация ограничена набором положительной TLS-квалификации; региональная доступность не гарантируется.\n" if q else '')
    return f"""# DNS-AI Observatory

**{status}** · {stamp}

**[AdGuard](lists/adguard.txt) · [Hosts](lists/hosts) · [Проверки CI](https://github.com/SergeCore/DNS-AI/actions/workflows/production.yml)**

Домены: **{metric('counts', 'published_domains')}** · DNS-пары: **{metric('counts', 'published_pairs')}** · IP: **{metric('infrastructure', 'unique_ips')}**.
{qualification}
![Сводка](monitoring/status.svg)

## История проверок и DNS-покрытие

![Доступность и давность проверок](monitoring/coverage.svg)

Накопленные проверки, не гарантия текущей доступности. {region}.

## Безопасность и надёжность IP

![VirusTotal, AbuseIPDB и ThreatFox](monitoring/reputation.svg)

![Актуальность аудита IP](monitoring/registry.svg)

RIPEstat / RPKI и HTTPS / TLS — в сводке выше.

## История публикаций

![История](monitoring/history.svg)

[Метрики](monitoring/latest.json) · [История JSON](monitoring/history.json) · [Ротация](monitoring/candidate-rotation.json) · [Целостность публикации](publication.json)
"""
