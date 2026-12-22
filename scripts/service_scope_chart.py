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
    parts = ['<svg xmlns="http://www.w3.org/2000/svg" width="960" height="232" viewBox="0 0 960 232" role="img" aria-label="Copilot и Meta Muse: число опубликованных DNS-пар">',
             '<rect width="960" height="232" rx="16" fill="#101a2b"/>',
             '<g font-family="Arial,sans-serif">',
             '<text x="24" y="33" font-size="24" font-weight="bold" fill="#ebf3ff">DNS-покрытие · Copilot и Meta Muse</text>',
             '<text x="640" y="61" font-size="17" text-anchor="middle" fill="#bfd1e4">DNS-пары</text>',
             '<text x="820" y="61" font-size="17" text-anchor="middle" fill="#bfd1e4">Домены</text>']
    for i, (label, domains, count) in enumerate(rows):
        y = 70 + 42 * i
        color = '#dce8f8' if count else '#94a3b8'
        parts.extend([f'<rect x="24" y="{y}" width="912" height="38" rx="8" fill="#1e293b"/>',
                      f'<text x="40" y="{y+26}" font-size="22" fill="#e2e8f0">{label}</text>',
                      f'<text x="640" y="{y+27}" font-size="27" text-anchor="middle" font-weight="bold" fill="{color}">{count}</text>',
                      f'<text x="820" y="{y+26}" font-size="22" text-anchor="middle" fill="{color}">{domains}</text>'])
    parts.append('<text x="24" y="217" font-size="16" fill="#bfd1e4">0 — нет опубликованных пар. DNS-покрытие не равно доступности.</text>')
    parts.append('</g></svg>')
    return ''.join(parts) + '\n'
