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

    status = {'publish': 'Список прошёл проверку для публикации',
              'hold': 'Сохранён предыдущий список'}[metrics['publication']]
    region = ' · '.join(
        name + ': ' + ('узел настроен' if metrics['regions'][key]['configured']
                       else 'нет доверенного замера')
        for name, key in [('Беларусь', 'belarus'), ('Россия', 'russia')]
    )
    cycle=metrics.get('cycle')
    cycle_text=''
    if cycle:
        fmt=lambda value: datetime.fromisoformat(value.replace('Z','+00:00')).astimezone(timezone(timedelta(hours=3))).strftime('%d.%m.%Y %H:%M:%S')
        trigger={'schedule':'Автоматический','workflow_dispatch':'Ручной','push':'Контрольный'}[cycle['trigger']]
        run=cycle['run_id'].split('-')[0]
        cycle_text=f'\n{trigger} запуск: **{fmt(cycle["started_at"])}** · подготовка завершена **{fmt(cycle["prepared_at"])}** (UTC+3). [Прогон #{run}](https://github.com/SergeCore/DNS-AI/actions/runs/{run}).\n'
    audit=metrics.get('client_tls_audit')
    audit_text=(f"\nРасширенный TLS-аудит: **{audit['published_checked']}/{audit['published_total']}** допущенных кандидатов проверено, **{audit['published_ok']}** успешных; резерв: **{audit['excluded_checked']}/{audit['excluded_total']}**. Не допущено новых пар: **{audit['deferred_additions']}**. Проверка GitHub Runner не заменяет региональную проверку.\n" if audit else '')
    q=metrics.get('qualification')
    qualification = (f"\nДопущенные пары: **{metric('qualification','working_pairs')}**; исключено из списков (на перепроверку): **{metric('qualification','excluded_pairs')}**. "
                     f"Домены без подтверждённой пары: **{metric('qualification','uncovered_domains')}**. "
                     "Допуск основан на исторической TLS-квалификации, а не свежей проверке всего списка. Региональная доступность не подтверждена.\n" if q else '')
    return f"""# DNS-AI Observatory

**{status}** · {stamp}
{cycle_text}

**[AdGuard](lists/adguard.txt) · [Hosts](lists/hosts) · [Проверки CI](https://github.com/SergeCore/DNS-AI/actions/workflows/production.yml)**

Домены: **{metric('counts', 'published_domains')}** · DNS-пары: **{metric('counts', 'published_pairs')}** · IP: **{metric('infrastructure', 'unique_ips')}**.
{qualification}
{audit_text}
![Сводка](monitoring/status.svg)

## Покрытие по сервисам

![Опубликованные DNS-пары и кандидаты](monitoring/coverage.svg)

Исключённые пары сохраняются для перепроверки. Сравнение покрытия и накопленные отказы привязаны к датам срезов. {region}.

## Безопасность и надёжность IP

![VirusTotal, AbuseIPDB, ThreatFox и RIPEstat/RPKI](monitoring/reputation.svg)

![Актуальность аудита IP](monitoring/registry.svg)

HTTPS / TLS — в сводке выше. План полного аудита — ежедневно; фактическое завершение показано отдельно. Для RIPEstat запросы означают попытки по IP (до двух HTTP-запросов на IP). «—» означает отсутствие подтверждённых данных, а не отсутствие угроз.

## История публикаций и фактических проверок

Соответствие исторических запусков cron-слотам оценочное: GitHub API не возвращает их исходное cron-выражение. Несопоставленный слот не доказывает конкретный пропущенный запуск.

![История](monitoring/history.svg)

[Метрики](monitoring/latest.json) · [История JSON](monitoring/history.json) · [Ротация](monitoring/candidate-rotation.json) · [Целостность публикации](publication.json)
"""
