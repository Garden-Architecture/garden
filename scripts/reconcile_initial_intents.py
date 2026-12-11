#!/usr/bin/env python3
"""Check a provisional initial-load intent file against its source snapshot.

This is a local mapping check, not a Ledger plan, identity reservation, approval,
or proof that externally referenced content is accessible.
"""
import argparse
import hashlib
import json
from pathlib import Path


def reconcile(snapshot, intents):
    if set(snapshot) != {'productTree'}:
        raise ValueError('unsupported snapshot field')
    tree = snapshot['productTree']
    if set(tree) - {'standardVersion', 'snapshotAt', 'productId', 'product'}:
        raise ValueError('unsupported Product Tree field')
    if tree['standardVersion'] != '0.1':
        raise ValueError('unsupported standard')
    root = tree['product']
    if tree.get('productId', root['id']) != root['id']:
        raise ValueError('Product identity mismatch')
    if root.get('organisationGoals'):
        raise ValueError('Organisation Goal mapping is not supported')
    nodes, links = {}, {}
    for intent in intents:
        kind, payload = intent['kind'], intent['payload']
        if kind == 'CreateNode':
            identity = payload['node_id']
            if identity in nodes: raise ValueError('duplicate Node identity')
            nodes[identity] = payload
        elif kind == 'CreateLink':
            identity = payload['link_id']
            if identity in links: raise ValueError('duplicate relationship identity')
            links[identity] = payload
        else:
            raise ValueError('unsupported initial-load intent')
    expected_nodes, expected_links = set(), set()
    counts = {'Product': 0, 'Goal': 0, 'Job': 0, 'WorkItem': 0}
    shapes = {'Product': ('goals', 'Goal'), 'Goal': ('jobs', 'Job'), 'Job': ('workItems', 'WorkItem')}
    kinds = {'Product': 'product', 'Goal': 'goal', 'Job': 'job', 'WorkItem': 'work-item'}

    def add_link(kind, origin, target):
        serialized = json.dumps([kind, origin, target], ensure_ascii=False, separators=(',', ':'))
        identity = 'product-link:' + hashlib.sha256(serialized.encode()).hexdigest()
        if identity in expected_links: raise ValueError('duplicate source relationship')
        expected_links.add(identity)
        expected = {'link_id': identity, 'from_node_id': origin, 'to_node_id': target, 'type': kind}
        if links.get(identity) != expected: raise ValueError('relationship mismatch: ' + identity)

    def visit(node, kind, order=None):
        identity = node['id']
        common = {'id', 'type', 'name', 'metadata', 'materials', 'relationships'}
        fields = {'Product': {'description', 'purpose', 'organisationGoals', 'goals'}, 'Goal': {'outcome', 'description', 'jobs'}, 'Job': {'jobToBeDone', 'workItems'}, 'WorkItem': {'description'}}
        if set(node) - (common | fields[kind]): raise ValueError('unsupported source field: ' + identity)
        if identity in expected_nodes or node['type'] != kind: raise ValueError('invalid source identity or type')
        if node.get('materials'): raise ValueError('Material mapping requires separate reconciliation')
        metadata = node.get('metadata', {})
        if 'gardenLedger' in metadata: raise ValueError('imported identity envelope requires separate reconciliation')
        expected_nodes.add(identity); counts[kind] += 1
        data = {'snapshotMetadata': metadata}
        if kind == 'Product':
            data.update(description=node['description'], purpose=node['purpose'], importSource={'standardVersion': '0.1'})
            if 'snapshotAt' in tree: data['importSource']['snapshotAt'] = tree['snapshotAt']
        elif kind == 'Goal':
            data['outcome'] = node['outcome']
            if 'description' in node: data['description'] = node['description']
        elif kind == 'Job': data['jobToBeDone'] = node['jobToBeDone']
        else: data['description'] = node['description']
        if order is not None: data['snapshotOrder'] = order
        expected = {'node_id': identity, 'title': node['name'], 'meta': {'ledger_id': 'product', 'resource_type': kinds[kind], 'schema_version': '1.0.0', 'data': data}}
        if nodes.get(identity) != expected: raise ValueError('Node field mismatch: ' + identity)
        relationships = node.get('relationships', [])
        if kind != 'WorkItem' and relationships: raise ValueError('external relationship requires separate reconciliation')
        for relation in relationships:
            if set(relation) != {'type', 'target'}: raise ValueError('unsupported relationship field')
            if relation['type'] not in ('depends-on', 'supersedes'): raise ValueError('unsupported relationship')
            add_link(relation['type'], identity, relation['target'])
        if kind in shapes:
            field, child_kind = shapes[kind]
            for child_order, child in enumerate(node.get(field, [])):
                add_link('contains', identity, child['id'])
                visit(child, child_kind, child_order)
    visit(root, 'Product')
    if expected_nodes != set(nodes) or expected_links != set(links): raise ValueError('extra or missing initial-load identities')
    return {'kind': 'local-initial-intent-reconciliation', 'sourceSha256': root.get('metadata', {}).get('sourceTextSha256'), 'counts': counts, 'nodes': len(nodes), 'relationships': len(links),
            'limitations': ['No target Ledger was contacted; identity availability and authority remain unverified.',
                            'Source narratives remain in snapshot metadata; separate accessible Materials require review.',
                            'No approval or authoritative import was created.']}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('snapshot', type=Path); parser.add_argument('intents', type=Path)
    args = parser.parse_args()
    print(json.dumps(reconcile(json.loads(args.snapshot.read_text()), json.loads(args.intents.read_text())), indent=2))

if __name__ == '__main__': main()
