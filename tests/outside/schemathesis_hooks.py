"""What tests/test_outside_api.py changes about the requests that Schemathesis makes."""
import itertools

import schemathesis

NUMBERS = itertools.count(1)


@schemathesis.hook
def before_call(context, case, kwargs):
    # A client of its own for each request, or the ten wrong tokens that a client has in a minute
    # would soon be used up, and after that there would be nothing left to see but 429.
    number = next(NUMBERS)
    case.headers['X-Forwarded-For'] = f'10.{number >> 16}.{number >> 8 & 255}.{number & 255}'
    # It finds the names of all principals. If it shut itself out, the rest would be 401.
    if case.path_parameters and case.path_parameters.get('principal_id') == 'tester':
        case.path_parameters['principal_id'] = 'somebody'
