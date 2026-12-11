#!/usr/bin/env python3
"""Compare two supplied Product snapshots; never query or mutate a Ledger."""
import argparse
import json
from pathlib import Path

CHILDREN = {'Product': ('goals', 'Goal'), 'Goal': ('jobs', 'Job'), 'Job': ('workItems', 'WorkItem')}


def index(snapshot):
    if not isinstance(snapshot, dict) or not isinstance(snapshot.get('productTree'), dict):
        raise ValueError('missing Product Tree envelope')
    tree = snapshot['productTree']
    if tree.get('standardVersion') != '0.1' or not isinstance(tree.get('product'), dict):
        raise ValueError('unsupported Product Tree envelope')
    nodes = {}

    def visit(node, kind, parent):
        if not isinstance(node, dict) or node.get('type') != kind or not isinstance(node.get('id'), str) or not node['id'].strip():
            raise ValueError('invalid node or hierarchy')
        identity = node['id']
        if identity in nodes:
            raise ValueError('duplicate identity: ' + identity)
        payload = dict(node)
        for field in ('goals', 'jobs', 'workItems'):
            if field in payload and (kind not in CHILDREN or field != CHILDREN[kind][0]):
                raise ValueError('invalid hierarchy field')
        children = []
        if kind in CHILDREN:
            field, child_kind = CHILDREN[kind]
            children = payload.pop(field, [])
            if not isinstance(children, list):
                raise ValueError('invalid hierarchy collection')
        metadata = payload.get('metadata')
        transport = None
        if metadata is not None:
            if not isinstance(metadata, dict):
                raise ValueError('invalid metadata')
            # Ledger transport details are separately checked, never silently
            # treated as portable source semantics.
            metadata = dict(metadata)
            transport = metadata.pop('gardenLedger', None)
            if metadata:
                payload['metadata'] = metadata
            else:
                payload.pop('metadata')
        nodes[identity] = (parent, payload, transport)
        for child in children:
            visit(child, child_kind, identity)

    visit(tree['product'], 'Product', None)
    if tree.get('productId', tree['product']['id']) != tree['product']['id']:
        raise ValueError('Product identity mismatch')
    return nodes


def compare(source, target):
    left, right = index(source), index(target)
    different = []
    transport = {'matching': 0, 'different': [], 'missingOnSource': [], 'missingOnTarget': []}
    for identity in sorted(left.keys() & right.keys()):
        lp, ld, lt = left[identity]
        rp, rd, rt = right[identity]
        if lt is None:
            transport['missingOnSource'].append(identity)
        if rt is None:
            transport['missingOnTarget'].append(identity)
        if lt is not None and rt is not None:
            if lt == rt:
                transport['matching'] += 1
            else:
                transport['different'].append(identity)
        fields = sorted(k for k in ld.keys() | rd.keys() if k not in ld or k not in rd or ld[k] != rd[k])
        if lp != rp:
            fields.insert(0, '$parent')
        if fields:
            different.append({'id': identity, 'fields': fields})
    return {'kind': 'supplied-snapshot-comparison', 'matching': len(left.keys() & right.keys()) - len(different),
            'different': different, 'transportEnvelope': transport, 'onlyInSourceSnapshot': sorted(left.keys() - right.keys()),
            'onlyInTargetSnapshot': sorted(right.keys() - left.keys()),
            'limitations': ['Only the supplied snapshot trees are compared; omission does not establish Ledger-wide identity availability.',
                            'The gardenLedger transport envelope is reported separately; equality does not establish authentic identity, provenance or history.',
                            'Snapshot completeness, authority, semantic correctness and import approval are not established.']}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('source', type=Path)
    parser.add_argument('target', type=Path)
    args = parser.parse_args()
    print(json.dumps(compare(json.loads(args.source.read_text()), json.loads(args.target.read_text())), indent=2))


if __name__ == '__main__':
    main()
