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
    result = hp.create_commitment("answer", classification="real", context={"path":"a"})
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
