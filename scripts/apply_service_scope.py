#!/usr/bin/env python3
"""Add owner-approved public service domains to restored config, not DNS rules."""
import argparse
import json
from pathlib import Path

ROOTS = ('copilot.cloud.microsoft', 'meta.ai')
GROUPS = {
    'Microsoft': ('copilot.cloud.microsoft',),
    'GitHub Copilot': ('githubcopilot.com', 'copilot-proxy.githubusercontent.com',
                       'origin-tracker.githubusercontent.com'),
    'Meta AI': ('meta.ai',),
}


def extend(config):
    domain_path = config / 'domains.txt'
    services_path = config / 'services.json'
    if any(not p.is_file() or p.is_symlink() for p in (domain_path, services_path)):
        raise ValueError('Missing service configuration')
    original = domain_path.read_text(encoding='utf-8')
    existing = {line.strip().lower().rstrip('.') for line in original.splitlines()
                if line.strip() and not line.lstrip().startswith('#')}
    additions = [root for root in ROOTS if root not in existing]
    data = json.loads(services_path.read_text(encoding='utf-8'))
    if data.get('schema_version') != 1 or not isinstance(data.get('services'), list):
        raise ValueError('Invalid service configuration')
    names = {}
    for entry in data['services']:
        if (not isinstance(entry, dict) or not isinstance(entry.get('name'), str)
                or not isinstance(entry.get('roots'), list)
                or not all(isinstance(s, str) for s in entry['roots'])
                or entry['name'] in names):
            raise ValueError('Invalid service group')
        names[entry['name']] = entry
    group_changed = False
    for name, roots in GROUPS.items():
        entry = names.get(name)
        if entry is None:
            entry = {'name': name, 'roots': []}
            data['services'].append(entry)
            group_changed = True
        for root in roots:
            if root not in entry['roots']:
                entry['roots'].append(root)
                group_changed = True
    if additions:
        domain_path.write_text(original + ('\n' if original and not original.endswith('\n') else '')
                               + '\n'.join(additions) + '\n', encoding='utf-8')
    if group_changed:
        services_path.write_text(json.dumps(data, ensure_ascii=False, indent=2) + '\n',
                                 encoding='utf-8')
    return len(additions)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--config', type=Path, required=True)
    args = parser.parse_args()
    added = extend(args.config)
    print(f'Approved service scope applied: {added} domain roots added; DNS admission unchanged.')
