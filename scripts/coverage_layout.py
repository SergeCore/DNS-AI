"""Render historical service observations directly from public aggregate data."""
from html import escape

OTHER = 'Другие сервисы'
SERVICES = frozenset({
    'CapCut', 'ChatGPT / OpenAI', 'Claude / Anthropic', 'Cursor', 'DeepL',
    'ElevenLabs', 'Gemini / Google AI', 'Grok / xAI', 'JetBrains AI',
    'Microsoft Copilot', 'Mistral AI', OTHER,
    'GitHub Copilot', 'GitHub Copilot / Visual Studio', 'Meta AI', 'Meta AI / Muse',
})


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


def render_coverage(rows):
    rows = coverage_rows(rows)
    h = max(178, 126 + 44 * len(rows))
    parts = [f'<svg xmlns="http://www.w3.org/2000/svg" width="960" height="{h}" viewBox="0 0 960 {h}" role="img" aria-label="Historical published DNS pair observations">',
             f'<rect width="960" height="{h}" rx="16" fill="#101a2b"/>',
             '<g font-family="Arial,sans-serif">',
             '<text x="24" y="34" font-size="24" font-weight="bold" fill="#ebf3ff">DNS-пары · накопленная история</text>',
             '<text x="24" y="61" font-size="15" fill="#bfd1e4">Успех / проверено · охват / всего · старше 24ч</text>']
    if not rows:
        parts.append('<text x="24" y="112" font-size="20" fill="#bfd1e4">Истории пока нет</text>')
    colors = ('#52c7a3', '#eab308', '#fa846b', '#43536b')
    for i, row in enumerate(rows):
        y = 100 + 44 * i
        label = escape(row['name'])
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
