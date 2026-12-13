"""Write vectors.json: a small subset of NIST's ACVP SLH-DSA test vectors.

    python tests/data/slh-dsa/extract.py ACVP-Server/gen-val/json-files > tests/data/slh-dsa/vectors.json

Picks, for every parameter set, the keyGen cases and the sigGen cases tests/test_rf_slhdsa.py
runs (the one with the shortest message in each pure or internal group, deterministic and
hedged), and stores each expected signature as its SHA-256 only. sigVer: the valid
signatures of three parameter sets, in full, from which the tests also derive invalid ones.
"""
import hashlib
import json
import sys
from pathlib import Path

root = Path(sys.argv[1])


def load(mode: str, name: str) -> dict:
    return json.loads((root / f'SLH-DSA-{mode}-FIPS205' / name).read_text(encoding='utf-8'))


def by_case(doc: dict) -> dict:
    return {(g['tgId'], t['tcId']): t for g in doc['testGroups'] for t in g['tests']}


out = {'source': {'repository': 'https://github.com/usnistgov/ACVP-Server',
                  'commit': sys.argv[2] if len(sys.argv) > 2 else None,
                  'files': 'gen-val/json-files/SLH-DSA-{keyGen,sigGen,sigVer}-FIPS205'},
       'keyGen': [], 'sigGen': [], 'sigVer': []}

prompt, expected = load('keyGen', 'prompt.json'), by_case(load('keyGen', 'expectedResults.json'))
for group in prompt['testGroups']:
    for test in group['tests'][:2]:
        result = expected[(group['tgId'], test['tcId'])]
        out['keyGen'].append({'parameterSet': group['parameterSet'], 'tcId': test['tcId'],
                              'skSeed': test['skSeed'], 'skPrf': test['skPrf'],
                              'pkSeed': test['pkSeed'], 'pk': result['pk']})

prompt, expected = load('sigGen', 'prompt.json'), by_case(load('sigGen', 'expectedResults.json'))
for group in prompt['testGroups']:
    if group.get('preHash') == 'preHash':
        continue
    test = min(group['tests'], key=lambda t: (len(t['message']), t['tcId']))
    signature = bytes.fromhex(expected[(group['tgId'], test['tcId'])]['signature'])
    case = {'parameterSet': group['parameterSet'], 'tcId': test['tcId'],
            'interface': group['signatureInterface'], 'deterministic': group['deterministic'],
            'sk': test['sk'], 'message': test['message'],
            'signature_bytes': len(signature), 'signature_sha256': hashlib.sha256(signature).hexdigest()}
    if group['signatureInterface'] == 'external':
        case['context'] = test['context']
    if not group['deterministic']:
        case['additionalRandomness'] = test['additionalRandomness']
    out['sigGen'].append(case)

prompt, expected = load('sigVer', 'prompt.json'), by_case(load('sigVer', 'expectedResults.json'))
for group in prompt['testGroups']:
    if group['parameterSet'] not in ('SLH-DSA-SHA2-256s', 'SLH-DSA-SHA2-128s', 'SLH-DSA-SHAKE-128s') \
            or group.get('preHash') == 'preHash':
        continue
    valid = [t for t in group['tests'] if expected[(group['tgId'], t['tcId'])]['testPassed']]
    test = min(valid, key=lambda t: (len(t['message']), t['tcId']))
    case = {'parameterSet': group['parameterSet'], 'tcId': test['tcId'],
            'interface': group['signatureInterface'], 'pk': test['pk'], 'message': test['message'],
            'signature': test['signature'], 'testPassed': True}
    if group['signatureInterface'] == 'external':
        case['context'] = test['context']
    out['sigVer'].append(case)

json.dump(out, sys.stdout, indent=1, sort_keys=True)
sys.stdout.write('\n')
