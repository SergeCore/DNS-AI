"""A compact dashboard card derived only from already published DNS pairs."""
GROUPS = (
    ('GitHub Copilot / Visual Studio', ('githubcopilot.com', 'copilot-proxy.githubusercontent.com',
                                        'origin-tracker.githubusercontent.com')),
    ('Microsoft Copilot', ('copilot.microsoft.com', 'copilot.cloud.microsoft')),
    ('Meta AI / Muse', ('meta.ai',)),
)


def service_counts(pairs):
    entries = {(ip, domain.lower().rstrip('.')) for ip, domain in pairs}
    result = []
    for label, suffixes in GROUPS:
        matched = {(ip, domain) for ip, domain in entries
                   if any(domain == suffix or domain.endswith('.' + suffix) for suffix in suffixes)}
        result.append((label, len({domain for _, domain in matched}), len(matched)))
    return result


def render_service_scope_svg(pairs):
    rows = service_counts(pairs)
    parts = ['<svg xmlns="http://www.w3.org/2000/svg" width="960" height="174" viewBox="0 0 960 174" role="img" aria-label="Copilot и Meta Muse: число опубликованных DNS-пар">',
             '<rect width="960" height="174" rx="14" fill="#101a2b"/>',
             '<text x="24" y="33" font-family="Arial,sans-serif" font-size="21" font-weight="bold" fill="#e2e8f0">Copilot и Meta Muse · покрытие DNS</text>']
    for i, (label, domains, count) in enumerate(rows):
        x = 24 + i * 310
        color = '#5eead4' if count else '#94a3b8'
        parts.extend([f'<rect x="{x}" y="48" width="292" height="87" rx="10" fill="#1e293b"/>',
                      f'<text x="{x+12}" y="70" font-family="Arial,sans-serif" font-size="15" fill="#e2e8f0">{label}</text>',
                      f'<text x="{x+12}" y="112" font-family="Arial,sans-serif" font-size="32" font-weight="bold" fill="{color}">{count}</text>',
                      f'<text x="{x+85}" y="111" font-family="Arial,sans-serif" font-size="15" fill="#cbd5e1">пар · {domains} доменов</text>'])
    parts.append('<text x="24" y="158" font-family="Arial,sans-serif" font-size="13" fill="#cbd5e1">Только опубликованные записи. 0 — нет опубликованных пар. Не показатель текущей доступности.</text>')
    parts.append('</svg>')
    return ''.join(parts) + '\n'
