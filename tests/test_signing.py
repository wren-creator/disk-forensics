"""The exact gap signing exists to close: a hash chain alone stops a
single-entry edit, but not a full rewrite-and-recompute by whoever has
write access to case.json, edit an entry, then fix up every hash after
it, and the chain still verifies internally. Several tests below run
that attack twice, once against an unsigned case (it succeeds, the
tampering is undetectable) and once against a signed one (it fails, the
forged entries have no valid signature), to demonstrate the actual
security property, not just that signing "works" in isolation.
"""
from __future__ import annotations

import hashlib
import json

import pytest

from core.case import Case, WorkflowError, _hash_tree
from core.signing import generate_investigator_key, load_private_key, load_public_key


def _rewrite_and_recompute(case_dir, tamper_index: int, new_detail: str) -> None:
    """Simulates an attacker with case.json write access: edit one
    entry's detail, then walk forward recomputing every entry_hash and
    prev_hash so the chain stays internally consistent. A pure hash
    chain can't tell this apart from a genuine untampered case, that's
    the whole point of also signing each entry."""
    manifest = case_dir / "case.json"
    data = json.loads(manifest.read_text())
    log = data["audit_log"]

    log[tamper_index]["detail"] = new_detail

    prev_hash = "0" * 64
    for entry in log:
        entry["prev_hash"] = prev_hash
        check = {k: v for k, v in entry.items() if k not in ("entry_hash", "signature")}
        entry["entry_hash"] = hashlib.sha256(
            json.dumps(check, sort_keys=True).encode("utf-8")
        ).hexdigest()
        # Deliberately NOT touching "signature": the attacker doesn't have
        # the private key, so a forged entry's signature (if any) is
        # simply stale/absent, which is exactly what should get caught.
        prev_hash = entry["entry_hash"]

    manifest.write_text(json.dumps(data, indent=2))


def test_generate_investigator_key_creates_both_files_with_restricted_private_perms(tmp_path):
    private_path, public_path = generate_investigator_key(tmp_path, "B. Hoff")

    assert private_path.exists()
    assert public_path.exists()
    assert (private_path.stat().st_mode & 0o777) == 0o600

    # round trip: a message signed by the private key verifies under the
    # public key loaded back from its own file.
    private_key = load_private_key(private_path)
    public_key = load_public_key(public_path)
    signature = private_key.sign(b"round trip check")
    public_key.verify(signature, b"round trip check")  # raises if invalid


def test_generate_investigator_key_refuses_to_overwrite(tmp_path):
    generate_investigator_key(tmp_path, "B. Hoff")
    with pytest.raises(FileExistsError):
        generate_investigator_key(tmp_path, "B. Hoff")


def test_unsigned_case_rewrite_and_recompute_attack_goes_undetected(tmp_path):
    """The gap this feature exists to close, shown happening."""
    case = Case.create_new(tmp_path, "Unsigned Case", "B. Hoff")
    case.add_evidence("Seagate 1TB, S/N XXXX", "USB 3.0")
    assert case.verify_audit_chain() is True

    _rewrite_and_recompute(case.case_dir, tamper_index=0, new_detail="case_name=Unsigned Case, investigator=ATTACKER")

    reloaded = Case.load(case.case_dir)
    assert reloaded.verify_audit_chain() is True  # tampering is invisible


def test_signed_case_rewrite_and_recompute_attack_is_detected(tmp_path):
    private_path, _ = generate_investigator_key(tmp_path / "keys", "B. Hoff")

    case = Case.create_new(tmp_path, "Signed Case", "B. Hoff", private_key_path=private_path)
    case.add_evidence("Seagate 1TB, S/N XXXX", "USB 3.0")
    assert case.verify_audit_chain() is True
    assert all("signature" in entry for entry in case.data["audit_log"])

    _rewrite_and_recompute(case.case_dir, tamper_index=0, new_detail="case_name=Signed Case, investigator=ATTACKER")

    with pytest.raises(ValueError, match="hash chain is broken"):
        Case.load(case.case_dir, private_key_path=private_path)


def test_reopening_a_signed_case_without_the_key_blocks_new_unsigned_entries(tmp_path):
    private_path, _ = generate_investigator_key(tmp_path / "keys", "B. Hoff")
    case = Case.create_new(tmp_path, "Signed Case", "B. Hoff", private_key_path=private_path)

    reloaded = Case.load(case.case_dir)  # no private_key_path this time
    with pytest.raises(RuntimeError, match="requires a signing key"):
        reloaded.add_evidence("Seagate 1TB", "USB 3.0")


def test_seal_signature_detects_rewritten_seal_hash(tmp_path):
    """Same attack, applied to the seal instead of the audit log: tamper
    with the sealed evidence tree, then rewrite the .seal.sha256 file to
    match. Unsigned: undetectable. Signed: the attacker can't forge a
    matching .sig without the key."""
    private_path, _ = generate_investigator_key(tmp_path / "keys", "B. Hoff")

    unsigned_case = Case.create_new(tmp_path / "unsigned", "Unsigned Case", "B. Hoff")
    ev1 = unsigned_case.add_evidence("Drive A", "USB 3.0")
    unsigned_case.confirm_read_only(ev1, "B. Hoff")
    (unsigned_case.case_dir / "evidence" / "note.txt").write_text("original")
    unsigned_seal = unsigned_case.close_case(tmp_path / "seals")

    signed_case = Case.create_new(tmp_path / "signed", "Signed Case", "B. Hoff", private_key_path=private_path)
    ev2 = signed_case.add_evidence("Drive B", "USB 3.0")
    signed_case.confirm_read_only(ev2, "B. Hoff")
    (signed_case.case_dir / "evidence" / "note.txt").write_text("original")
    signed_seal = signed_case.close_case(tmp_path / "seals")

    assert unsigned_case.verify_seal(unsigned_seal) is True
    assert signed_case.verify_seal(signed_seal) is True

    # attacker tampers with evidence, then rewrites the hash file to match
    for case, seal in ((unsigned_case, unsigned_seal), (signed_case, signed_seal)):
        (case.case_dir / "evidence" / "note.txt").write_text("tampered by attacker")
        new_hash = _hash_tree(case.case_dir, exclude=case.SEALED_TREE_EXCLUDE)
        seal.write_text(new_hash)

    assert unsigned_case.verify_seal(unsigned_seal) is True  # undetectable
    assert signed_case.verify_seal(signed_seal) is False     # caught: no valid .sig for the new hash


def test_signed_case_continues_signing_after_reload_with_key(tmp_path):
    private_path, _ = generate_investigator_key(tmp_path / "keys", "B. Hoff")
    case = Case.create_new(tmp_path, "Signed Case", "B. Hoff", private_key_path=private_path)
    ev = case.add_evidence("Seagate 1TB", "USB 3.0")

    reloaded = Case.load(case.case_dir, private_key_path=private_path)
    reloaded.confirm_read_only(ev, "B. Hoff")  # new entry, appended after reload

    assert reloaded.verify_audit_chain() is True
    assert all("signature" in entry for entry in reloaded.data["audit_log"])

    with pytest.raises(WorkflowError):
        reloaded.record_analysis(ev, file_count=1)  # still gated, signing doesn't change workflow rules
