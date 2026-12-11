#!/usr/bin/env python3
"""Check the identity and dependency integrity of two Product Tree snapshots."""
import argparse
import re
from pathlib import Path

ID = r'GA-WI-\d+\.\d+\.\d+'
ROW = re.compile(r'^\| (' + ID + r') — [^|]+ \|.*?\| (F0|F1|F2|LATER) \|(?: (.*?) \| (.*?) \|)?$', re.M)
ALLOWED = {'planned', 'partial', 'complete', 'complete (retrospective)', 'deferred', 'superseded'}


def validate(current: str, baseline: str) -> list[str]:
    errors = []
    rows = ROW.findall(current)
    previous = ROW.findall(baseline)
    ids = [row[0] for row in rows]
    old_ids = [row[0] for row in previous]
    raw_ids = re.findall(r'^\| (' + ID + r') — ', current, re.M)
    if len(raw_ids) != len(rows):
        errors.append('malformed Work Item rows')
    if not rows or not previous:
        errors.append('missing Work Item rows in current or baseline tree')
    if len(ids) != len(set(ids)):
        errors.append('duplicate current Work Item IDs')
    if len(old_ids) != len(set(old_ids)):
        errors.append('duplicate baseline Work Item IDs')
    missing = sorted(set(old_ids) - set(ids))
    if missing:
        errors.append('baseline IDs missing: ' + ', '.join(missing))
    for item, increment, status, dependencies in rows:
        if status not in ALLOWED:
            errors.append(f'{item}: invalid or absent status {status!r}')
        if increment in {'F2', 'LATER'} and status != 'deferred':
            errors.append(f'{item}: out-of-scope increment must remain deferred')
        if dependencies != '—':
            refs = [part.strip() for part in dependencies.split(',')]
            if any(not re.fullmatch(ID, ref) for ref in refs):
                errors.append(f'{item}: malformed dependency list')
            for ref in refs:
                if ref not in ids:
                    errors.append(f'{item}: unknown dependency {ref}')
                if ref == item:
                    errors.append(f'{item}: self dependency')
    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('current', type=Path)
    parser.add_argument('baseline', type=Path)
    args = parser.parse_args()
    errors = validate(args.current.read_text(), args.baseline.read_text())
    if errors:
        print('\n'.join(errors))
        return 1
    print('Product Tree identities, statuses and dependency references are valid.')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
