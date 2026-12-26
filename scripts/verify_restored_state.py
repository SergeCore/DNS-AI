#!/usr/bin/env python3
"""Bind a decrypted, already allowlisted next-state snapshot to its Git publication.

The seed on the first bootstrap has no public counterpart; do not invoke this
check for that seed. No key is required and diagnostics never include records.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys

from validate_public_release import FILES, QUALIFIED_FILES
from qualification import CONTINUITY
from security_audit import summarize as summarize_security
from coverage_layout import DETAIL_FILES


class ContinuityError(ValueError):
    """Safe, fixed diagnostic; never include contents, paths or exceptions."""


def require(condition, reason):
    if not condition:
        raise ContinuityError(reason)


def regular(root, name, limit):
    path = root
    for part in name.split('/'):
        path = path / part
        require(not path.is_symlink(), 'unexpected link')
    require(path.is_file() and path.stat().st_size <= limit, 'missing or oversized file')
    return path


def digest(path):
    with path.open('rb') as f:
        return hashlib.file_digest(f, 'sha256').hexdigest()


def read_object(path):
    def unique(pairs):
        d = {}
        for k, v in pairs:
            require(k not in d, 'duplicate JSON key')
            d[k] = v
        return d
    obj = json.loads(path.read_text(encoding='utf-8'), object_pairs_hook=unique)
    require(isinstance(obj, dict), 'invalid JSON object')
    return obj


def verify(root, public):
    # Fixed paths, not paths supplied by the manifest. No reads in .git.
    expected = FILES - {'publication.json'}
    manifest = read_object(regular(public, 'publication.json', 100_000))
    files = manifest.get('files')
    # Accept only the complete old or new fixed public inventory for continuity.
    require(isinstance(files, dict) and set(files) in (expected, expected | DETAIL_FILES, QUALIFIED_FILES - {'publication.json'}), 'invalid manifest inventory')
    expected = set(files)
    for name in sorted(expected):
        path = regular(public, name, 160_000_000 if name == 'state.tar.gz.enc' else 20_000_000)
        require(files[name] == digest(path), 'public file checksum mismatch')

    checksum = regular(public, 'state.tar.gz.enc.sha256', 100).read_bytes()
    require(checksum == (files['state.tar.gz.enc'] + '  state.tar.gz.enc\n').encode('ascii'),
            'ciphertext checksum mismatch')
    engine = read_object(regular(public,CONTINUITY,100_000)) if CONTINUITY in files else None
    for name in ('hosts', 'adguard.txt'):
        previous = regular(root, 'previous/' + name, 20_000_000)
        require(digest(previous) == (engine['files'][name] if engine else files['lists/' + name]), 'restored DNS file differs')

    decision = read_object(regular(root, 'previous/last-decision.json', 20_000_000))
    aggregate = read_object(regular(public, 'monitoring/latest.json', 20_000_000))
    run_id = manifest.get('run_id')
    require(isinstance(run_id, str) and re.fullmatch(r'[0-9]+-[0-9]+', run_id)
            and decision.get('run_id') == run_id, 'restored run identity mismatch')
    require(manifest.get('status') in ('publish', 'hold')
            and decision.get('status') == (engine['status'] if engine else manifest['status'])
            and manifest['status'] == aggregate.get('publication'),
            'restored decision mismatch')
    counts = aggregate.get('counts')
    require(isinstance(counts, dict), 'aggregate counts missing')
    rows = [s.split() for s in regular(public, 'lists/hosts', 20_000_000)
            .read_text(encoding='ascii').splitlines() if s.strip() and not s.startswith('#')]
    require(all(len(row) == 2 for row in rows), 'invalid public hosts row')
    if 'security_audit' in aggregate:
        ledger=read_object(regular(root,'previous/security-audit.json',20_000_000))
        try:
            actual=summarize_security(ledger,{row[0] for row in rows})
        except (ValueError,TypeError,KeyError,AttributeError):
            raise ContinuityError('invalid restored security ledger') from None
        require(actual==aggregate['security_audit'],'restored security ledger mismatch')
    if engine:
        source_rows=[s.split() for s in regular(root,'previous/hosts',20_000_000).read_text(encoding='ascii').splitlines() if s.strip() and not s.startswith('#')]
        require(all(len(r)==2 for r in source_rows), 'invalid engine source row')
        require(len(source_rows)==engine.get('pairs') and len({r[1] for r in source_rows})==engine.get('domains'), 'engine source totals mismatch')
        source_revision=hashlib.sha256(('\n'.join(sorted(' '.join(r) for r in source_rows))+'\n').encode('ascii')).hexdigest()[:16]
        require(source_revision==engine.get('revision') and {tuple(r) for r in rows}<={tuple(r) for r in source_rows}, 'public feed is not a qualified source subset')

    normalized = sorted(' '.join(row) for row in rows)
    revision = hashlib.sha256(('\n'.join(normalized) + '\n').encode('ascii')).hexdigest()[:16]
    require(manifest.get('revision') == revision, 'public hosts revision mismatch')
    for k, num in (('pairs', len(rows)), ('domains', len({r[1] for r in rows}))):
        values = (manifest.get(k), counts.get('published_' + k))
        if engine:
            require(engine.get('run_id')==run_id and decision.get('published_'+k)==engine.get(k), 'restored engine counts mismatch')
        else: values += (decision.get('published_' + k),)
        require(all(type(v) is int and v == num for v in values), 'restored counts mismatch')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', required=True, type=Path)
    parser.add_argument('--public-root', required=True, type=Path)
    args = parser.parse_args()
    try:
        verify(args.root, args.public_root)
    except ContinuityError as e:
        print(f'Restored publication rejected: {e}', file=sys.stderr)
        return 1
    except (OSError, ValueError, RecursionError, TypeError):
        print('Restored publication unreadable or malformed.', file=sys.stderr)
        return 1
    print('Restored state matches the previous public release.')
    return 0


if __name__ == '__main__':
    sys.exit(main())
