"""Render historical service observations directly from public aggregate data."""
from html import escape
from service_scope_chart import service_counts

OTHER = 'Другие сервисы'
SERVICES = frozenset({
    'CapCut', 'ChatGPT / OpenAI', 'Claude / Anthropic', 'Cursor', 'DeepL',
    'ElevenLabs', 'Gemini / Google AI', 'Grok / xAI', 'JetBrains AI',
    'Microsoft Copilot', 'Mistral AI', OTHER,
    'GitHub Copilot', 'GitHub Copilot / Visual Studio', 'Meta AI', 'Meta AI / Muse',
})

SERVICE_CARDS = {
    'Gemini / Google AI': 'gemini', 'ChatGPT / OpenAI': 'openai',
    'Claude / Anthropic': 'claude', 'DeepL': 'deepl', 'Cursor': 'cursor',
    'JetBrains AI': 'jetbrains', 'Grok / xAI': 'grok', 'ElevenLabs': 'elevenlabs',
    'CapCut': 'capcut', 'Microsoft Copilot': 'microsoft-copilot',
    'GitHub Copilot / Visual Studio': 'github-copilot', 'Meta AI / Muse': 'meta-muse',
    'Mistral AI': 'mistral', OTHER: 'other',
}
DETAIL_FILES = frozenset('monitoring/service-' + slug + '.svg' for slug in SERVICE_CARDS.values())
ALIASES = {'GitHub Copilot': 'GitHub Copilot / Visual Studio', 'Meta AI': 'Meta AI / Muse'}



def coverage_rows(rows):
    if not isinstance(rows, list) or len(rows) > len(SERVICES):
        raise ValueError('Invalid service observations')
    seen = set()
    for row in rows:
        if not isinstance(row, dict) or row.get('name') not in SERVICES - seen:
            raise ValueError('Invalid service label')
        seen.add(row['name'])
        count = [row.get(k) for k in ('total', 'ok', 'single', 'repeated', 'unknown', 'stale')]
        if any(type(n) is not int or not 0 <= n <= 10**12 for n in count):
            raise ValueError('Invalid service count')
        total, ok, single, repeated, unknown, stale = count
        if total != ok + single + repeated + unknown or stale > total:
            raise ValueError('Inconsistent service observations')
        percent = row.get('success_percent')
        if ((ok + single + repeated == 0) != (percent is None) or
                (percent is not None and (type(percent) is not int or not 0 <= percent <= 100))):
            raise ValueError('Invalid success percentage')
    # Preserve the engine's ranking among named services.
    return sorted(rows, key=lambda row: row['name'] == OTHER)


def presentation_rows(rows, pairs):
    existing = {}
    for row in coverage_rows(rows):
        name = ALIASES.get(row['name'], row['name'])
        if name in existing:
            raise ValueError('Duplicated service alias')
        existing[name] = dict(row, name=name)
    counts = {name: (domains, count) for name, domains, count in service_counts(pairs)}
    names = [name for name in existing if name != OTHER]
    names += [name for name in SERVICE_CARDS if name not in existing and name != OTHER]
    names += [OTHER]
    return [(name, existing.get(name), counts.get(name)) for name in names]


def render_coverage(rows, pairs=()):
    rows = presentation_rows(rows, pairs)
    h = max(178, 126 + 44 * len(rows))
    parts = [f'<svg xmlns="http://www.w3.org/2000/svg" width="960" height="{h}" viewBox="0 0 960 {h}" role="img" aria-label="Historical published DNS pair observations">',
             f'<rect width="960" height="{h}" rx="16" fill="#101a2b"/>',
             '<g font-family="Arial,sans-serif">',
             '<text x="24" y="34" font-size="24" font-weight="bold" fill="#ebf3ff">DNS-пары · накопленная история</text>',
             '<text x="24" y="61" font-size="15" fill="#bfd1e4">Успех / проверено · охват / всего · старше 24ч</text>']
    colors = ('#52c7a3', '#eab308', '#fa846b', '#43536b')
    for i, (name, row, published) in enumerate(rows):
        y = 100 + 44 * i
        label = escape(name)
        if row is None:
            parts.append(f'<text x="24" y="{y}" font-size="18" fill="#dce8f8">{label}</text>')
            parts.append(f'<rect x="320" y="{y-17}" width="340" height="22" rx="4" fill="#43536b"/>')
            value = 'Нет отдельной истории'
            if published is not None:
                value = f'Опубл. пар: {published[1]} · —'
            parts.append(f'<text x="680" y="{y}" font-size="17" fill="#bfd1e4">{value}</text>')
            continue
        total = row['total']
        checked = total - row['unknown']
        parts.append(f'<text x="24" y="{y}" font-size="18" fill="#dce8f8">{label}</text>')
        parts.append(f'<rect x="320" y="{y-17}" width="340" height="22" rx="4" fill="#43536b"/>')
        cumulative = 0
        left = 320
        for key, color in zip(('ok', 'single', 'repeated', 'unknown'), colors):
            cumulative += row[key]
            right = 320 + (340 * cumulative // total if total else 0)
            if right > left:
                parts.append(f'<rect x="{left}" y="{y-17}" width="{right-left}" height="22" fill="{color}"/>')
            left = right
        success = '—' if row['success_percent'] is None else str(row['success_percent']) + '%'
        parts.append(f'<text x="680" y="{y}" font-size="17" fill="#ebf3ff">{success} · {checked}/{total} · {row["stale"]}</text>')
    parts.append(f'<text x="24" y="{h-18}" font-size="14" fill="#bfd1e4">Зелёный: успех · жёлтый: один отказ · красный: повторные · серый: нет истории</text>')
    parts.append('</g></svg>')
    return ''.join(parts) + '\n'

def render_service_cards(rows, pairs=()):
    cards = {}
    for name, row, published in presentation_rows(rows, pairs):
        parts = ['<svg xmlns="http://www.w3.org/2000/svg" width="960" height="176" viewBox="0 0 960 176" role="img" aria-label="Service observation detail">',
                 '<rect width="960" height="176" rx="16" fill="#101a2b"/>',
                 '<g font-family="Arial,sans-serif">',
                 f'<text x="24" y="34" font-size="24" font-weight="bold" fill="#ebf3ff">{escape(name)}</text>']
        if row is None:
            parts.append('<text x="24" y="82" font-size="22" fill="#bfd1e4">Нет отдельной истории проверок</text>')
        else:
            checked = row['total'] - row['unknown']
            success = '—' if row['success_percent'] is None else str(row['success_percent']) + '%'
            for i, (title, value) in enumerate((
                    ('Успех', success), ('Проверено / всего', f'{checked}/{row["total"]}'),
                    ('Старше 24ч', str(row['stale'])))):
                x = 24 + i * 310
                parts.extend([f'<rect x="{x}" y="48" width="292" height="80" rx="10" fill="#1e293b"/>',
                              f'<text x="{x+12}" y="71" font-size="17" fill="#bfd1e4">{title}</text>',
                              f'<text x="{x+12}" y="110" font-size="29" font-weight="bold" fill="#ebf3ff">{value}</text>'])
        note = 'Накопленные наблюдения, не текущая доступность.'
        if published is not None:
            note = f'Опубликовано: {published[1]} DNS-пар · {published[0]} доменов. Не показатель доступности.'
        parts.append(f'<text x="24" y="156" font-size="17" fill="#bfd1e4">{note}</text>')
        parts.append('</g></svg>')
        cards['monitoring/service-' + SERVICE_CARDS[name] + '.svg'] = ''.join(parts) + '\n'
    return cards


def service_details_markdown(prefix=''):
    # Fixed paths, no URL or label exposed from private configuration.
    lines = ['<details>', '<summary>Все сервисы — отдельные графики</summary>', '']
    for label, slug in SERVICE_CARDS.items():
        lines.append(f'![{label}]({prefix}monitoring/service-{slug}.svg)')
        lines.append('')
    lines.append('</details>')
    return '\n'.join(lines)
