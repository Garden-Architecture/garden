#!/usr/bin/env python3
"""Read-only, local migration audit; never imports or changes a Ledger."""
import argparse
import hashlib
import json
import re
from collections import Counter
from pathlib import Path

if __package__:
    from .preview_product_tree_import import preview
else:
    from preview_product_tree_import import preview

ROOT = Path(__file__).resolve().parent.parent


def audit_narrative_sections(source: str) -> list[dict]:
    """Inventory non-tree context without claiming it is a target Material."""
    matches = list(re.finditer(r'^# (Product Tree|Appendix [A-Z] — .+)$', source, re.M))
    if not matches or matches[0].group(1) != 'Product Tree':
        raise ValueError('missing Product Tree boundary')
    sections = [('Preamble', source[:matches[0].start()])]
    for i, match in enumerate(matches[1:], 1):
        if not match.group(1).startswith('Appendix '):
            raise ValueError('unexpected Product Tree boundary')
        end = matches[i + 1].start() if i + 1 < len(matches) else len(source)
        sections.append((match.group(1), source[match.start():end]))
    return [{'title': title, 'sha256': hashlib.sha256(text.encode('utf-8')).hexdigest(),
             'bytes': len(text.encode('utf-8')), 'disposition': 'retained-in-source-text-not-yet-accessible-material'}
            for title, text in sections]


def audit_tree(source: str) -> dict:
    product = preview(source)['productTree']['product']
    goals = product['goals']
    jobs = [job for goal in goals for job in goal['jobs']]
    items = [item for job in jobs for item in job['workItems']]
    by_id = {item['id']: item for item in items}
    goals_by_id = {goal['id']: goal for goal in goals}
    jobs_by_id = {job['id']: job for job in jobs}
    job_parent = {job['id']: goal['id'] for goal in goals for job in goal['jobs']}
    item_parent = {item['id']: job['id'] for job in jobs for item in job['workItems']}
    product_fields = {'Product ID': ('id',), 'Product name': ('name',), 'Description': ('description',), 'Purpose': ('purpose',)}
    for label, keys in product_fields.items():
        matches = re.findall(r'^\*\*' + re.escape(label) + r':\*\*[^\S\r\n]*(.+)$', source, re.M)
        if len(matches) != 1 or matches[0].strip().strip('`') != product[keys[0]]:
            raise ValueError(f'Product field mismatch: {label}')
    if product['metadata']['sourceText'] != source or product['metadata']['sourceTextSha256'] != hashlib.sha256(source.encode('utf-8')).hexdigest():
        raise ValueError('source preservation mismatch')
    rows = []
    in_tree = False
    active_goal = active_job = None
    seen_goals, seen_jobs = set(), set()
    for line_no, line in enumerate(source.splitlines(), 1):
        if line == '# Product Tree':
            in_tree = True
            continue
        if in_tree and line.startswith('# Appendix'):
            break
        if not in_tree:
            continue
        goal_match = re.fullmatch(r'## Goal (GA-G\d+) — (.+)', line)
        if goal_match:
            active_goal, title = goal_match.groups(); active_job = None
            if active_goal not in goals_by_id or goals_by_id[active_goal]['name'] != title or active_goal in seen_goals:
                raise ValueError(f'Goal identity or title mismatch at line {line_no}')
            seen_goals.add(active_goal)
            continue
        job_match = re.fullmatch(r'### Job (GA-J\d+\.\d+) — (.+)', line)
        if job_match:
            active_job, title = job_match.groups()
            if active_job not in jobs_by_id or jobs_by_id[active_job]['name'] != title or job_parent[active_job] != active_goal or active_job in seen_jobs:
                raise ValueError(f'Job identity, title or parent mismatch at line {line_no}')
            seen_jobs.add(active_job)
            continue
        if line.startswith('**Outcome:**') and active_goal and not active_job:
            if goals_by_id[active_goal]['outcome'] != line.removeprefix('**Outcome:**').strip():
                raise ValueError(f'Goal outcome mismatch at line {line_no}')
        if line.startswith('**Measures:**') and active_goal and not active_job:
            if goals_by_id[active_goal].get('metadata', {}).get('measures') != line.removeprefix('**Measures:**').strip():
                raise ValueError(f'Goal measures mismatch at line {line_no}')
        if line.startswith('**Job To Be Done:**') and active_job:
            if jobs_by_id[active_job]['jobToBeDone'] != line.removeprefix('**Job To Be Done:**').strip():
                raise ValueError(f'Job meaning mismatch at line {line_no}')
        if not line.startswith('| GA-WI-'):
            continue
        cells = [cell.strip() for cell in line.strip('|').split('|')]
        if len(cells) != 6:
            raise ValueError(f'malformed Work Item at line {line_no}')
        match = re.fullmatch(r'(GA-WI-\d+\.\d+\.\d+) — (.+)', cells[0])
        if not match:
            raise ValueError(f'invalid Work Item at line {line_no}')
        identity, title = match.groups()
        node = by_id.get(identity)
        if node is None or item_parent.get(identity) != active_job:
            raise ValueError(f'unmapped Work Item {identity}')
        metadata = node['metadata']
        dependencies = [] if cells[5] == '—' else [entry.strip() for entry in cells[5].split(',')]
        expected = (title, cells[1], cells[2], cells[3], cells[4], dependencies)
        actual = (node['name'], node['description'], metadata['acceptanceEvidence'], metadata['increment'], metadata['status'], metadata['dependencyReferences'])
        if expected != actual:
            raise ValueError(f'Work Item field mismatch {identity}')
        rows.append({'id': identity, 'sourceLine': line_no, 'fieldsChecked': ['identity', 'title', 'description', 'acceptance', 'increment', 'status', 'dependencies'], 'dependencyCount': len(dependencies)})
    if len(rows) != len(items) or len({item['id'] for item in rows}) != len(rows):
        raise ValueError('Work Item count or identity mismatch')
    if seen_goals != set(goals_by_id) or seen_jobs != set(jobs_by_id):
        raise ValueError('Goal or Job count mismatch')
    return {'sourceSha256': hashlib.sha256(source.encode('utf-8')).hexdigest(), 'productId': product['id'], 'productFieldsChecked': sorted(product_fields), 'goalFieldsChecked': ['identity', 'title', 'outcome', 'measures'], 'jobFieldsChecked': ['identity', 'title', 'parent', 'jobToBeDone'], 'goals': len(goals), 'jobs': len(jobs), 'workItems': len(items), 'dependencies': sum(row['dependencyCount'] for row in rows), 'statuses': dict(Counter(item['metadata']['status'] for item in items)), 'workItemFields': rows}


def inventory(root: Path) -> list[dict]:
    paths = [root / 'AGENTS.md']
    paths += list((root / 'context').rglob('*.md'))
    paths += list((root / 'context' / 'evidence').rglob('*.json'))
    for directory in ('docs/decisions', 'docs/learning', 'docs/provenance'):
        paths += list((root / directory).rglob('*.md'))
    records = []
    for path in sorted(set(paths)):
        if path in {root / 'context' / 'evidence' / name for name in ('migration-context-audit.json', 'migration-audit-latest.json')}:
            continue  # Generated reports cannot stably inventory themselves or each other.
        if not path.is_file() or path.is_symlink():
            raise ValueError(f'context source unavailable or symlinked: {path}')
        data = path.read_bytes()
        records.append({'path': path.relative_to(root).as_posix(), 'sha256': hashlib.sha256(data).hexdigest(), 'bytes': len(data), 'classification': 'local-source-not-yet-material', 'targetLocator': None})
    return records


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, default=ROOT)
    args = parser.parse_args()
    root = args.root.resolve()
    source = (root / 'context' / 'Garden_Architecture_Product_Tree_v0.2.md').read_text()
    result = {'kind': 'read-only-migration-audit', 'tree': audit_tree(source), 'narrativeSections': audit_narrative_sections(source), 'localContext': inventory(root), 'limitations': ['No Ledger plan was created or submitted.', 'Mapped Product, Goal, Job and Work Item fields were checked against source text; semantic appropriateness, preamble and appendix mapping require separate review.', 'Narrative section hashes prove only local text inventory, not separate target Material availability or semantics.', 'Local context hashes do not create accessible target Materials or decide visibility.', 'Existing target identities and conflicts are not assessed.', 'Owner approval is required before actual import or authority cutover.']}
    print(json.dumps(result, indent=2, ensure_ascii=False))

if __name__ == '__main__':
    main()
