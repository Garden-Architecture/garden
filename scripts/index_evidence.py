#!/usr/bin/env python3
"""Generate a discovery index; detected normative sentences still require human review."""
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CONTEXT = ROOT / 'context'
TREE = CONTEXT / 'Garden_Architecture_Product_Tree_v0.1.md'
SOURCES = ('ledger-kernel', 'product-tree')

def work_items(text):
    rows = []
    for line in text.splitlines():
        match = re.match(r'^\| (GA-WI-\d+\.\d+\.\d+) — ([^|]+) \|.*\| (F0|F1|F2|LATER) \|$', line)
        if match:
            rows.append({'id': match.group(1), 'title': match.group(2).strip(), 'increment': match.group(3), 'status': 'planned'})
    ids = [row['id'] for row in rows]
    if not rows or len(ids) != len(set(ids)):
        raise ValueError('missing or duplicate work items')
    return rows

def candidates(text, source):
    section = 'preamble'
    rows = []
    for number, line in enumerate(text.splitlines(), 1):
        if line.startswith('#'):
            section = line.lstrip('#').strip()
        if re.search(r'\b(MUST(?: NOT)?|SHOULD(?: NOT)?|MAY)\b', line) and not line.startswith('#'):
            rows.append({'id': f'{source}:L{number}', 'source': source, 'line': number, 'section': section, 'status': 'unreviewed', 'tests': [], 'gap': 'Candidate only; identify and map individual clauses.'})
    return rows

def main():
    output = CONTEXT / 'evidence'
    output.mkdir(exist_ok=True)
    work_path = output / 'work-items.json'
    if work_path.exists() or (output / 'requirement-candidates.json').exists():
        raise SystemExit('Evidence index already exists; refusing to overwrite recorded status.')
    work_path.write_text(json.dumps(work_items(TREE.read_text()), indent=2) + '\n')
    requirements = []
    for source in SOURCES:
        requirements.extend(candidates((CONTEXT / 'references' / (source + '.md')).read_text(), source))
    (output / 'requirement-candidates.json').write_text(json.dumps(requirements, indent=2) + '\n')
    print(f'Indexed {len(work_items(TREE.read_text()))} work items and {len(requirements)} unreviewed requirement candidates.')

if __name__ == '__main__':
    main()
