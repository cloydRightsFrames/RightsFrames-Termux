import hashlib
import pytest
from core import rf_honeypot as hp

class MemoryLedger:
    def __init__(self): self.entries, self.anchors = [], 0
    def append_entry(self, kind, payload):
        row = {"id": len(self.entries)+1, "entry_type": kind, "payload": payload}
        self.entries.append(row); return row
    def create_anchor(self):
        self.anchors += 1; return {"seq": self.anchors, "test_double": True}

def test_commitment_roundtrip_and_tamper():
    ledger = MemoryLedger()
    result = hp.create_commitment({"result":"x"}, classification="decoy",
                                  context={"test":True}, backend=ledger)
    assert hp.verify_reveal(result["commitment_sha256"], result["reveal"])
    changed = dict(result["reveal"], answer={"result":"altered"})
    assert not hp.verify_reveal(result["commitment_sha256"], changed)
    payload = ledger.entries[0]["payload"]
    assert "salt" not in payload and payload["classification"] == "hidden"

def test_context_and_classification_are_bound():
    result = hp.create_commitment("answer", classification="real", context={"path":"a"},
                                  backend=MemoryLedger())
    assert not hp.verify_reveal(result["commitment_sha256"],
                                dict(result["reveal"], classification="decoy"))
    assert not hp.verify_reveal(result["commitment_sha256"],
                                dict(result["reveal"], context={"path":"b"}))

@pytest.mark.parametrize("door", ["agent_exit","verify_notice","decoy_area"])
def test_allowlisted_interaction(door):
    ledger = MemoryLedger()
    hp.record_interaction(door=door, disposition="opened", backend=ledger)
    payload = ledger.entries[0]["payload"]
    assert payload["privacy"] == "no_direct_network_identifier"
    assert not ({"ip","ip_address","user_agent","cookie"} & set(payload))

def test_rejects_arbitrary_route():
    with pytest.raises(ValueError):
        hp.record_interaction(door="https://unowned.example/", disposition="opened")

def test_canary_register_and_anchor():
    ledger = MemoryLedger()
    result = hp.register_canary(canary_id="canary-1",
        content_sha256=hashlib.sha256(b"decoy").hexdigest(), backend=ledger, anchor=True)
    assert result["entry"]["entry_type"] == hp.ENTRY_CANARY
    assert result["anchor"]["seq"] == 1

def test_weight_validation():
    assert hp.choose_classification() in {"real","decoy"}
    with pytest.raises(ValueError): hp.choose_classification(real_weight=0)

@pytest.mark.parametrize("bad", ["203.0.113.5", "2001:db8::1", "https://x.example/a", "a b", "", "a"*97, "x\n"])
def test_identifiers_must_be_opaque(bad):
    ledger = MemoryLedger()
    with pytest.raises(ValueError):
        hp.record_interaction(door="decoy_area", disposition="opened", resource_id=bad, backend=ledger)
    with pytest.raises(ValueError):
        hp.register_canary(canary_id=bad, content_sha256="0"*64, backend=ledger)
    assert ledger.entries == []

@pytest.mark.parametrize("bad", ["ab " * 21 + "a", "g"*64, "0"*63, "0"*64 + "\n"])
def test_digest_must_be_exact_hex(bad):
    ledger = MemoryLedger()
    with pytest.raises(ValueError):
        hp.register_canary(canary_id="c1", content_sha256=bad, backend=ledger)
    assert ledger.entries == []

def test_unhashable_input_is_a_value_error():
    with pytest.raises(ValueError):
        hp.record_interaction(door=["decoy_area"], disposition="opened", backend=MemoryLedger())
    with pytest.raises(ValueError):
        hp.create_commitment("x", classification=["real"], backend=MemoryLedger())

def test_ledger_entry_leaks_nothing_about_answer_or_context():
    ledger = MemoryLedger()
    hp.create_commitment("yes", classification="real", context={"path":"a"}, backend=ledger)
    assert set(ledger.entries[0]["payload"]) == {
        "schema", "commitment_id", "commitment_sha256", "classification", "created_at_ns"}
