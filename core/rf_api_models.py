"""What the API answers, as docs/openapi.json tells it (tools/rf_openapi.py).

The endpoints answer with plain JSON; nothing here runs with a request. The tests check real
answers against these descriptions, so they cannot drift apart unnoticed.
"""
from __future__ import annotations

from typing import Annotated, Any, Literal

from pydantic import AfterValidator, BaseModel, ConfigDict, Field

if __package__:
    from . import rf_core
else:
    import rf_core

HASH = r'^[0-9a-f]{64}$'
TIME = r'^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}Z$'


# Control characters, blanks other than the space, and what has no width or turns the direction of
# the text: they would make two types look the same, or a list of entries look like something else.
_UNSEEN = (r'\x00-\x1f\x7f-\xa0\xad\u061c\u1680\u180e\u2000-\u200f\u2028-\u202f\u205f-\u206f'
           r'\u3000\ufeff')


def _not_our_own(entry_type: str) -> str:
    if entry_type in rf_core.OWN_TYPES:
        raise ValueError('the node writes entries of this type itself')
    return entry_type


# The type of an entry that a client sends. An older record can hold any other text as well.
EntryType = Annotated[str, Field(
    min_length=1, max_length=rf_core.MAX_ENTRY_TYPE, pattern=f'^[^ {_UNSEEN}]([^{_UNSEEN}]*[^ {_UNSEEN}])?$',
    json_schema_extra={'not': {'enum': sorted(rf_core.OWN_TYPES)}},
    description='What the entry is about, such as payment.approved: one line that can be seen, without a blank '
                'at either end, and none of the types that the node writes itself.'), AfterValidator(_not_our_own)]


class Answer(BaseModel):
    model_config = ConfigDict(extra='forbid')


class Error(BaseModel):
    """Every error has this form; 422 lists what is wrong with each field."""
    model_config = ConfigDict(extra='forbid')
    detail: str = Field(description='What is wrong, for a person. Programs go by the status.')
    request_id: str | None = Field(default=None, description='The number under which the log of the node has more.')


class Head(Answer):
    ledger_count: int = Field(ge=0, description='Entries in the ledger; ids run from 1 to this without a gap.')
    ledger_head: str = Field(pattern=HASH, description='entry_hash of the last entry; 64 zeros if there is none.')
    anchor_count: int = Field(ge=0)


class StoredEntry(Answer):
    id: int = Field(ge=1)
    ts: str = Field(pattern=TIME, description='When the node wrote the entry, UTC.')
    entry_type: str
    payload: str = Field(description='The canonical JSON text from which the hash was made, byte for byte.')
    prev_hash: str = Field(pattern=HASH)
    entry_hash: str = Field(pattern=HASH)


class NewEntry(Answer):
    id: int = Field(ge=1)
    ts: str = Field(pattern=TIME)
    entry_type: str
    payload: dict[str, Any]
    prev_hash: str = Field(pattern=HASH)
    entry_hash: str = Field(pattern=HASH)


class EntryPage(Answer):
    entries: list[StoredEntry]
    next_after_id: int | None = Field(description='after_id for the next page; null on the last one.')


class NewEntryOfBatch(Answer):
    id: int = Field(ge=1)
    ts: str = Field(pattern=TIME)
    entry_hash: str = Field(pattern=HASH)


class NewBatch(Answer):
    count: int = Field(ge=1)
    first_id: int = Field(ge=1)
    last_id: int = Field(ge=1)
    entries: list[NewEntryOfBatch] = Field(description='In the order of the request.')


class Part(Answer):
    ok: bool
    detail: str


class Check(Answer):
    ok: bool = Field(description='Both parts are.')
    chain: Part = Field(description='Every entry and its link to the one before.')
    anchors: Part = Field(description='Every anchor, its signatures, and the ledger that it commits to.')
    checked_at: str = Field(pattern=TIME, description='When the check began.')
    seconds: float = Field(ge=0)


class Anchor(BaseModel):
    """docs/EVIDENCE-BUNDLE-SPEC.md describes the fields of each version."""
    model_config = ConfigDict(extra='allow')
    schema_: str = Field(alias='schema', description='rf.anchor.v1 to v6')
    anchor_hash: str = Field(pattern=HASH)


class AnchorPage(Answer):
    anchors: list[Anchor]
    total: int = Field(ge=0, description='Anchors in the anchor log; seq runs from 1 to this.')
    next_after_seq: int | None = Field(description='after_seq for the next page; null on the last one.')


class Proof(BaseModel):
    """docs/EVIDENCE-BUNDLE-SPEC.md describes the fields."""
    model_config = ConfigDict(extra='allow')
    schema_: str = Field(alias='schema')


class Disclosure(Answer):
    """docs/EVIDENCE-BUNDLE-SPEC.md says how salt and content make private_sha256."""
    schema_: Literal['rf.disclosure.v1'] = Field(alias='schema')
    entry_id: int = Field(ge=1)
    entry_hash: str = Field(pattern=HASH)
    salt: str = Field(pattern=r'^[0-9a-f]{128}$')
    content: str = Field(description='The canonical JSON text of the private part, byte for byte as it was hashed.')


class DisclosurePage(Answer):
    disclosures: list[Disclosure]
    next_after_id: int | None = Field(description='after_id for the next page; null on the last one.')


class Erased(Answer):
    erased: list[int] = Field(description='The entries whose private parts this request erased.')
    more: bool = Field(description='Others are left: send the request again.')
    entry_id: int | None = Field(description='The private.erased entry in the ledger; null if there was nothing to erase.')
    overwritten: bool = Field(description="Nothing of them is left in the node's files. false: somebody is still reading "
                                          'the whole record; the rest goes by itself when that is over.')


class Principal(Answer):
    id: str
    scopes: list[str]
    label: str
    created_at: str
    revoked_at: str | None
    expires_at: str | None = Field(description='null: the token has no end.')
    previous_token_until: str | None = Field(default=None, description='Until then the replaced token is valid too.')


class PrincipalList(Answer):
    principals: list[Principal]


class NewPrincipal(Answer):
    principal: str
    scopes: list[str]
    token: str = Field(description='Shown now and never again.')


class NewToken(Answer):
    principal: str
    token: str = Field(description='Shown now and never again.')


class Revoked(Answer):
    revoked: str


class Alive(Answer):
    status: Literal['alive']


class Ready(Answer):
    status: Literal['ready']


class NotReady(Answer):
    status: Literal['not ready']
    reason: Literal['ledger', 'disk']


class Health(Answer):
    service: Literal['rightsframes-core']
    status: Literal['ok', 'degraded', 'checking'] = Field(description='checking: the first check is not over yet.')
    ledger_ok: bool | None
    anchors_ok: bool | None
    checked_at: str | None = Field(description='When the check began whose result this is.')


def answers(status: int, model: Any, description: str = 'Done.', **errors: str) -> dict[str, Any]:
    """The `responses` and `status_code` of a route: its answer, and what each error means there
    (as e404='no such entry')."""
    responses: dict[int | str, dict[str, Any]] = {status: {'model': model, 'description': description}}
    for code, meaning in errors.items():
        responses[int(code[1:])] = {'model': Error, 'description': meaning}
    return {'status_code': status, 'responses': responses}


# What every request with a token can meet.
COMMON: dict[int | str, dict[str, Any]] = {
    401: {'model': Error, 'description': 'No token, or not a valid one.'},
    403: {'model': Error, 'description': 'The token has not got the scope that this needs.'},
    429: {'model': Error, 'description': 'This client sent ten wrong tokens within a minute. Retry-After says when.'},
    500: {'model': Error, 'description': 'The node failed. Its log has more under request_id.'},
    503: {'model': Error, 'description': 'Busy: nothing was done. Retry-After says when to ask again.'},
}
DISK_FULL: dict[int | str, dict[str, Any]] = {
    507: {'model': Error, 'description': 'The disk of the node is full; nothing was written.'},
}
