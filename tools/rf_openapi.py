#!/usr/bin/env python3
"""docs/openapi.json: the contract of the API, made from its code.

    python tools/rf_openapi.py generate    write it
    python tools/rf_openapi.py check       exit 1 if the file is not what the code says

The server itself does not hand it out (openapi_url is off).
"""
from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
DOCUMENT = ROOT / 'docs' / 'openapi.json'
DESCRIPTION = '''Append to a tamper-evident record, read it, and take proofs from it. docs/API-V1.md is the guide.

Every answer has the header `X-Request-ID`, the number of the request in the log of the node: the
caller's own, if it sent a plain one.'''
SCHEMES = {
    'token': {'type': 'http', 'scheme': 'bearer',
              'description': 'rfp1.<principal>.<secret>, from tools/rf_principal.py or POST /v1/principals.'},
    'tokenHeader': {'type': 'apiKey', 'in': 'header', 'name': 'X-API-Key', 'description': 'The same, without a scheme.'},
    'nodeKey': {'type': 'apiKey', 'in': 'header', 'name': 'X-API-Key',
                'description': 'The one key of the node (RF_API_KEY), for the two endpoints before /v1.'},
}


_ERROR = {'application/json': {'schema': {'$ref': '#/components/schemas/Error'}}}
# What can be wrong with any request that has a body.
BODY = {
    '400': {'description': 'The request body is not JSON.', 'content': _ERROR},
    '408': {'description': 'The request body did not arrive in time.', 'content': _ERROR},
    '413': {'description': 'The request is larger than 393,216 bytes.', 'content': _ERROR},
}


def _scope_of(route: Any) -> str | None:
    for dependency in route.dependant.dependencies:
        scope = getattr(dependency.call, 'scope', None)
        if scope is not None:
            return scope
    return None


def _routes(router: Any) -> dict[tuple[str, str], Any]:
    from fastapi.routing import APIRoute
    return {(route.path, method.lower()): route for route in router.routes if isinstance(route, APIRoute)
            for method in route.methods or ()}


def document() -> dict[str, Any]:
    sys.path.insert(0, str(ROOT))
    from fastapi.openapi.utils import get_openapi

    from core import app as application
    from core import rf_api_v1

    routes = {**_routes(application.app), **_routes(rf_api_v1.router)}
    told = get_openapi(title='RightsFrames API', version=rf_api_v1.API_VERSION, description=DESCRIPTION,
                       routes=application.app.routes)
    told['components']['securitySchemes'] = SCHEMES
    for left_out in ('ctx', 'input'):  # core/app.py does not repeat what was sent
        del told['components']['schemas']['ValidationError']['properties'][left_out]
    for path, methods in told['paths'].items():
        for method, operation in methods.items():
            route = routes[path, method]
            scope = _scope_of(route)
            operation['operationId'] = route.name
            # The two headers with a token are the security schemes, not parameters of each operation.
            kept = [p for p in operation.pop('parameters', []) if p['name'].lower() not in ('authorization', 'x-api-key')]
            for parameter in kept:  # one that may be left out cannot be sent as null
                for choice in parameter['schema'].pop('anyOf', []):
                    parameter['schema'].update({} if choice == {'type': 'null'} else choice)
            if kept:
                operation['parameters'] = kept
            for answer in operation['responses'].values():
                if answer.get('content', {}).get('text/plain') == _ERROR['application/json']:
                    answer['content'] = _ERROR  # FastAPI expects errors in the form of the answer
            if 'requestBody' in operation:
                operation['responses'].update({code: answer for code, answer in BODY.items()
                                               if code not in operation['responses']})
            elif not kept:
                operation['responses'].pop('422', None)
            if scope is not None:
                operation['security'] = [{'token': []}, {'tokenHeader': []}]
                operation['x-scope'] = scope
                operation['description'] = f"{operation.get('description', '')}\n\nScope: `{scope}`.".strip()
            elif path in ('/entries', '/anchor'):
                operation['security'] = [{'nodeKey': []}]
            else:
                operation['security'] = []
    return told


def text() -> str:
    return json.dumps(document(), indent=1, ensure_ascii=False, sort_keys=True) + '\n'


def main(argv: list[str]) -> int:
    if argv == ['generate']:
        DOCUMENT.write_text(text(), encoding='utf-8')
        print(f'wrote {DOCUMENT.relative_to(ROOT)}')
        return 0
    if argv == ['check']:
        if DOCUMENT.is_file() and DOCUMENT.read_text(encoding='utf-8') == text():
            print('docs/openapi.json is what the code says')
            return 0
        print('docs/openapi.json is not what the code says: run python tools/rf_openapi.py generate', file=sys.stderr)
        return 1
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == '__main__':
    raise SystemExit(main(sys.argv[1:]))
