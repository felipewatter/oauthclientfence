"""Offline CLI with explicit gate status and redacted reports."""
import argparse
import json
import sys
from . import __version__
from .engine import LEVELS, RULES, audit, compare, ordered
from .model import InputError, parse_inventory, parse_policy, read_json


def report(findings, digests, threshold):
    rows = ordered(findings)
    counts = {level: sum(f.severity == level for f in rows) for level in LEVELS}
    passed = not any(LEVELS[f.severity] >= LEVELS[threshold] for f in rows)
    return {'schema_version': 1, 'tool_version': __version__, 'inputs_sha256': digests,
            'threshold': threshold, 'passed': passed, 'counts': counts,
            'findings': [f.as_dict() for f in rows]}


def sarif(rep):
    def severity(level):
        return 'error' if LEVELS[level] >= 3 else 'warning' if level == 'medium' else 'note'
    return {'$schema': 'https://json.schemastore.org/sarif-2.1.0.json', 'version': '2.1.0',
            'runs': [{'tool': {'driver': {'name': 'OAuthClientFence', 'version': __version__,
                     'rules': [{'id': k, 'shortDescription': {'text': v[1]},
                                'defaultConfiguration': {'level': severity(v[0])}}
                               for k, v in sorted(RULES.items())]}},
                     'properties': {k: v for k, v in rep.items() if k != 'findings'},
                     'results': [{'ruleId': f['rule'], 'level': severity(f['severity']),
                                  'message': {'text': f"{f['client']}: {f['field']}: {f['message']} ({f['count']})"},
                                  'partialFingerprints': {'oauthClientFence/v1': f['fingerprint']},
                                  'properties': {'client': f['client'], 'field': f['field'], 'count': f['count']}}
                                 for f in rep['findings']]}]}


def main(argv=None):
    parser = argparse.ArgumentParser(prog='oauthclientfence', description=__doc__)
    parser.add_argument('--version', action='version', version=__version__)
    subs = parser.add_subparsers(dest='command', required=True)
    for name in ('audit', 'diff'):
        p = subs.add_parser(name)
        p.add_argument('--inventory', required=True)
        p.add_argument('--policy', required=True)
        p.add_argument('--format', choices=('text', 'json', 'sarif'), default='text')
        p.add_argument('--fail-on', choices=tuple(LEVELS), default='high')
        if name == 'diff': p.add_argument('--baseline', required=True)
    args = parser.parse_args(argv)
    try:
        doc, digest = read_json(args.inventory)
        clients = parse_inventory(doc)
        doc, pdigest = read_json(args.policy)
        policy = parse_policy(doc)
        digests = {'inventory': digest, 'policy': pdigest}
        findings = audit(clients, policy)
        if args.command == 'diff':
            doc, bdigest = read_json(args.baseline)
            findings += compare(parse_inventory(doc), clients)
            digests['baseline'] = bdigest
    except InputError as exc:
        print(f'Input rejected: {exc}', file=sys.stderr)
        return 2
    rep = report(findings, digests, args.fail_on)
    if args.format == 'json': print(json.dumps(rep, indent=2, sort_keys=True))
    elif args.format == 'sarif': print(json.dumps(sarif(rep), indent=2, sort_keys=True))
    else:
        print(f"Gate: {'PASS' if rep['passed'] else 'BLOCK'} | threshold={args.fail_on}")
        for f in rep['findings']:
            print(f"{f['severity'].upper():8} {f['rule']} {f['client']} {f['field']}: {f['message']} ({f['count']})")
        print('Counts:', ' '.join(f'{k}={v}' for k, v in rep['counts'].items()))
    return 0 if rep['passed'] else 1
