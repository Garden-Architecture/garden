#!/usr/bin/env python3
"""Produce a non-authoritative Product Tree snapshot preview from the local planning tree."""
import argparse
import hashlib
import json
import re
from pathlib import Path


def preview(markdown: str) -> dict:
    def field(name):
        matches = re.findall(r'^\*\*' + re.escape(name) + r':\*\*[^\S\r\n]*(.+)$', markdown, re.M)
        if len(matches) != 1:
            raise ValueError(f'missing or duplicate {name}')
        return matches[0].strip().strip('`')

    product = {'id': field('Product ID'), 'type': 'Product', 'name': field('Product name'),
               'description': field('Description'), 'purpose': field('Purpose'), 'goals': []}
    product['metadata'] = {'migrationPreview': True, 'source': 'human-readable Product Tree',
                           'sourceVersion': field('Version'), 'sourceText': markdown,
                           'sourceTextSha256': hashlib.sha256(markdown.encode('utf-8')).hexdigest()}
    goal = job = None
    ids = {product['id']}
    in_tree = False
    for line in markdown.splitlines():
        if line == '# Product Tree':
            in_tree = True
            continue
        if not in_tree:
            continue
        if line.startswith('# Appendix'):
            break
        m = re.match(r'^## Goal (GA-G\d+) — (.+)$', line)
        if m:
            goal = {'id': m[1], 'type': 'Goal', 'name': m[2], 'jobs': []}
            product['goals'].append(goal)
            job = None
            if goal['id'] in ids:
                raise ValueError('duplicate identity: ' + goal['id'])
            ids.add(goal['id'])
            continue
        m = re.match(r'^\*\*Outcome:\*\*\s*(.+)$', line)
        if m and goal is not None and job is None:
            if 'outcome' in goal:
                raise ValueError('duplicate Goal outcome: ' + goal['id'])
            goal['outcome'] = m[1]
            continue
        m = re.match(r'^### Job (GA-J\d+\.\d+) — (.+)$', line)
        if m:
            if goal is None:
                raise ValueError('Job without Goal')
            job = {'id': m[1], 'type': 'Job', 'name': m[2], 'workItems': []}
            goal['jobs'].append(job)
            if job['id'] in ids:
                raise ValueError('duplicate identity: ' + job['id'])
            ids.add(job['id'])
            continue
        m = re.match(r'^\*\*Measures:\*\*\s*(.+)$', line)
        if m and goal is not None and job is None:
            if 'measures' in goal.get('metadata', {}):
                raise ValueError('duplicate Goal measures: ' + goal['id'])
            goal.setdefault('metadata', {})['measures'] = m[1]
            continue
        m = re.match(r'^\*\*Job To Be Done:\*\*\s*(.+)$', line)
        if m and job is not None:
            if 'jobToBeDone' in job:
                raise ValueError('duplicate Job To Be Done: ' + job['id'])
            job['jobToBeDone'] = m[1]
            continue
        if line.startswith('| GA-WI-'):
            cells = [cell.strip() for cell in line.strip('|').split('|')]
            if len(cells) != 6 or job is None:
                raise ValueError('malformed Work Item or missing Job')
            match = re.fullmatch(r'(GA-WI-\d+\.\d+\.\d+) — (.+)', cells[0])
            if not match:
                raise ValueError('invalid Work Item identity')
            identity, title = match.groups()
            if identity in ids:
                raise ValueError('duplicate identity: ' + identity)
            ids.add(identity)
            deps = [] if cells[5] == '—' else [d.strip() for d in cells[5].split(',')]
            work = {'id': identity, 'type': 'WorkItem', 'name': title, 'description': cells[1],
                    'metadata': {'acceptanceEvidence': cells[2], 'increment': cells[3],
                                 'status': cells[4], 'dependencyReferences': deps}}
            if deps:
                work['relationships'] = [{'type': 'depends-on', 'target': dep} for dep in deps]
            job['workItems'].append(work)
            continue
        if not line.strip() or line == '---' or line.startswith('| Work Item |') or line.startswith('|---'):
            continue
        raise ValueError('unhandled Product Tree content: ' + line[:160])
    if not product['goals']:
        raise ValueError('no Product Tree Goals')
    for g in product['goals']:
        if not g.get('outcome'):
            raise ValueError('Goal missing outcome: ' + g['id'])
        for j in g['jobs']:
            if not j.get('jobToBeDone'):
                raise ValueError('Job missing Job To Be Done: ' + j['id'])
            for w in j['workItems']:
                for dep in w['metadata']['dependencyReferences']:
                    if dep not in ids:
                        raise ValueError('unknown dependency: ' + dep)
    return {'productTree': {'standardVersion': '0.1', 'productId': product['id'], 'product': product}}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('source', type=Path)
    args = parser.parse_args()
    print(json.dumps(preview(args.source.read_text()), indent=2, ensure_ascii=False))


if __name__ == '__main__':
    main()
