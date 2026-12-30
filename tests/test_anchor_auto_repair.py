"""The API repairs an anchor log torn by a crash when it starts, and only then."""
import json
import sqlite3

import pytest

pytest.importorskip('httpx2')
from fastapi.testclient import TestClient  # noqa: E402

import core.app as appmod  # noqa: E402
from core import rf_core  # noqa: E402

PATHS = (('DATA_DIR', ''), ('DB_PATH', 'ledger.db'), ('PRIVATE_KEY_PATH', 'signing_key.pem'),
         ('PUBLIC_KEY_PATH', 'signing_key.pub.pem'), ('KEY_ID_PATH', 'signing_key.id'),
         ('ANCHOR_PATH', 'anchors.jsonl'), ('LOCK_PATH', 'anchors.lock'))


@pytest.fixture()
def node(tmp_path, monkeypatch):
    base = tmp_path / 'node'
    base.mkdir()
    for name, leaf in PATHS:
        monkeypatch.setattr(rf_core, name, base / leaf if leaf else base)
    monkeypatch.setenv('RF_PQ_SIGNING', 'off')
    monkeypatch.setattr(appmod, 'ANCHOR_AUTO_REPAIR', True)
    rf_core.append_entry('evt', {'n': 1})
    rf_core.create_anchor()
    return base


def _tear() -> bytes:
    fragment = b'{"schema":"rf.anc'
    with rf_core.ANCHOR_PATH.open('ab') as handle:
        handle.write(fragment)
    return fragment


def _repairs() -> list[dict]:
    conn = sqlite3.connect(rf_core.DB_PATH)
    try:
        rows = conn.execute("SELECT payload FROM ledger_entries "
                            "WHERE entry_type = 'maintenance.anchor_log.repaired'").fetchall()
    finally:
        conn.close()
    return [json.loads(row[0]) for row in rows]


def _start() -> None:
    with TestClient(appmod.app, base_url='http://localhost') as client:
        assert client.get('/health').status_code in (200, 503)


def test_start_repairs_a_torn_log_and_records_it(node):
    good = rf_core.ANCHOR_PATH.read_bytes()
    fragment = _tear()
    _start()
    assert rf_core.ANCHOR_PATH.read_bytes() == good
    assert [r['fragment_bytes'] for r in _repairs()] == [len(fragment)]
    assert (node / _repairs()[0]['quarantine']).read_bytes() == fragment
    assert rf_core.verify_chain()[0] and rf_core.verify_anchors()[0]
    assert rf_core.create_anchor()['seq'] == 2  # anchoring resumes with nobody at the keyboard
    _start()
    assert len(_repairs()) == 1


def test_start_leaves_a_clean_log_and_ledger_untouched(node):
    before = rf_core.ANCHOR_PATH.read_bytes()
    _start()
    assert rf_core.ANCHOR_PATH.read_bytes() == before and _repairs() == []


def test_repair_never_hides_tampering_with_a_complete_line(node):
    """A log that ends properly but was edited is not torn: it stays as it is, and fails."""
    raw = rf_core.ANCHOR_PATH.read_bytes()
    anchor = json.loads(raw)
    anchor['ledger_head'] = 'f' * 64
    forged = (json.dumps(anchor) + '\n').encode()
    rf_core.ANCHOR_PATH.write_bytes(forged)
    _start()
    assert rf_core.ANCHOR_PATH.read_bytes() == forged and _repairs() == []
    assert not rf_core.verify_anchors()[0]


def test_a_forged_anchor_without_its_newline_is_kept_and_still_fails(node):
    anchor = json.loads(rf_core.ANCHOR_PATH.read_bytes())
    anchor['ledger_head'] = 'f' * 64
    rf_core.ANCHOR_PATH.write_bytes(json.dumps(anchor).encode())
    _start()
    assert [r['action'] for r in _repairs()] == ['terminated']
    assert not rf_core.verify_anchors()[0]


def test_off_switch_and_bad_value(node, monkeypatch):
    _tear()
    torn = rf_core.ANCHOR_PATH.read_bytes()
    monkeypatch.setattr(appmod, 'ANCHOR_AUTO_REPAIR', False)
    _start()
    assert rf_core.ANCHOR_PATH.read_bytes() == torn and _repairs() == []
    monkeypatch.setenv('RF_ANCHOR_AUTO_REPAIR', 'off')
    assert appmod._auto_repair_enabled() is False
    monkeypatch.setenv('RF_ANCHOR_AUTO_REPAIR', 'maybe')
    with pytest.raises(ValueError, match='on or off'):
        appmod._auto_repair_enabled()


def test_a_server_that_does_not_sign_leaves_the_repair_to_its_operator(node, monkeypatch):
    _tear()
    torn = rf_core.ANCHOR_PATH.read_bytes()
    monkeypatch.setenv('RF_SIGNING', 'off')  # deploy/ gives it the anchor log read-only
    _start()
    assert rf_core.ANCHOR_PATH.read_bytes() == torn and _repairs() == []
    monkeypatch.setenv('RF_SIGNING', 'on')
    _start()
    assert rf_core.ANCHOR_PATH.read_bytes() != torn and len(_repairs()) == 1


def test_a_failed_repair_is_logged_and_the_service_still_starts(node, monkeypatch, caplog):
    _tear()
    torn = rf_core.ANCHOR_PATH.read_bytes()

    def full_disk(*_args, **_kwargs):
        raise OSError('no space left on device')

    monkeypatch.setattr(rf_core, 'append_entry', full_disk)
    _start()
    assert 'could not be repaired' in caplog.text
    # The ledger entry comes first, so a repair that cannot be recorded changes nothing.
    assert rf_core.ANCHOR_PATH.read_bytes() == torn


def test_a_crash_between_the_record_and_the_repair_is_repaired_on_the_next_start(node, monkeypatch):
    good = rf_core.ANCHOR_PATH.read_bytes()
    _tear()
    torn, real = rf_core.ANCHOR_PATH.read_bytes(), rf_core.append_entry

    def dies_after_the_record(entry_type, payload):
        real(entry_type, payload)
        raise OSError('power lost')

    monkeypatch.setattr(rf_core, 'append_entry', dies_after_the_record)
    _start()
    assert len(_repairs()) == 1 and rf_core.ANCHOR_PATH.read_bytes() == torn != good
    monkeypatch.setattr(rf_core, 'append_entry', real)
    _start()
    assert len(_repairs()) == 2 and rf_core.ANCHOR_PATH.read_bytes() == good
    assert rf_core.verify_chain()[0] and rf_core.verify_anchors()[0]
