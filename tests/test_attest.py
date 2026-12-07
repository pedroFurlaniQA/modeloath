"""Signed run reports and the hash-chained ledger."""

import json

import pytest

from modelseal.attest import GENESIS, append_to_ledger, build_run_report, envelope_hash, verify_ledger
from modelseal.cli import EXIT_AUTHENTICITY, EXIT_INTEGRITY, EXIT_OK, main
from modelseal.errors import ManifestError
from modelseal.signing import save_public_key


def _report(n):
    return build_run_report(
        [],
        {"passed": n, "failed": 0, "skipped": 0, "errors": 0, "exit_status": 0},
        "2026-01-01T00:00:00+00:00",
        "2026-01-01T00:01:00+00:00",
        "completed",
    )


@pytest.fixture
def ledger(tmp_path, private_key):
    path = tmp_path / "runs.jsonl"
    for n in range(4):
        append_to_ledger(path, _report(n), private_key)
    return path


def _lines(path):
    return path.read_text(encoding="utf-8").splitlines()


def _write(path, lines):
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def test_chain_is_linked(ledger, private_key):
    entries = [json.loads(line) for line in _lines(ledger)]
    assert entries[0]["report"]["previous"] == GENESIS
    for prev, cur in zip(entries, entries[1:]):
        assert cur["report"]["previous"] == envelope_hash(prev)
    assert [e["report"]["sequence"] for e in entries] == [0, 1, 2, 3]
    result = verify_ledger(ledger, private_key.public_key())
    assert result.ok and result.entries == 4 and result.head == envelope_hash(entries[-1])


def test_report_contents(ledger):
    report = json.loads(_lines(ledger)[0])["report"]
    assert report["type"] == "modelseal.run-report"
    assert set(report["machine"]) == {"hostname", "os", "python", "modelseal"}


def test_edited_entry_breaks_signature(ledger, private_key):
    lines = _lines(ledger)
    entry = json.loads(lines[1])
    entry["report"]["tests"]["failed"] = 0
    entry["report"]["tests"]["passed"] = 999  # make a run look better than it was
    lines[1] = json.dumps(entry)
    _write(ledger, lines)
    result = verify_ledger(ledger, private_key.public_key())
    assert any("entry 1" in e for e in result.signature_errors)
    assert any("entry 2" in e for e in result.chain_errors)  # the next link breaks too


def test_resigned_entry_still_breaks_chain(ledger, private_key):
    """Even with the key, rewriting history breaks the next entry's link."""
    lines = _lines(ledger)
    report = json.loads(lines[1])["report"]
    report["tests"]["passed"] = 999
    from modelseal.signing import signature_block

    lines[1] = json.dumps({"report": report, "signature": signature_block(private_key, report)})
    _write(ledger, lines)
    result = verify_ledger(ledger, private_key.public_key())
    assert not result.signature_errors
    assert any("entry 2" in e and "previous" in e for e in result.chain_errors)


def test_deleted_entry_detected(ledger, private_key):
    lines = _lines(ledger)
    del lines[1]
    _write(ledger, lines)
    result = verify_ledger(ledger, private_key.public_key())
    assert not result.ok and any("sequence" in e for e in result.chain_errors)


def test_reordered_entries_detected(ledger, private_key):
    lines = _lines(ledger)
    lines[1], lines[2] = lines[2], lines[1]
    _write(ledger, lines)
    assert not verify_ledger(ledger, private_key.public_key()).ok


def test_truncated_tail_needs_expected_head(ledger, private_key):
    head = verify_ledger(ledger, private_key.public_key()).head
    _write(ledger, _lines(ledger)[:-1])
    # Without an external record, dropping the newest entry is invisible...
    assert verify_ledger(ledger, private_key.public_key()).ok
    # ...with the head hash kept elsewhere, it is caught.
    assert not verify_ledger(ledger, private_key.public_key(), expected_head=head).ok


def test_garbage_line_detected(ledger, private_key):
    lines = _lines(ledger)
    lines.insert(2, "not json")
    _write(ledger, lines)
    assert not verify_ledger(ledger, private_key.public_key()).ok


def test_wrong_key(ledger, other_private_key):
    result = verify_ledger(ledger, other_private_key.public_key())
    assert len(result.signature_errors) == 4


def test_missing_ledger(tmp_path, private_key):
    with pytest.raises(ManifestError):
        verify_ledger(tmp_path / "nope.jsonl", private_key.public_key())


def test_cli_ledger_verify(ledger, private_key, other_private_key, tmp_path):
    good, bad = tmp_path / "good.pub", tmp_path / "bad.pub"
    save_public_key(private_key.public_key(), good)
    save_public_key(other_private_key.public_key(), bad)
    assert main(["ledger", "verify", str(ledger), "--pubkey", str(good)]) == EXIT_OK
    assert main(["ledger", "verify", str(ledger), "--pubkey", str(bad)]) == EXIT_AUTHENTICITY
    lines = _lines(ledger)
    del lines[0]
    _write(ledger, lines)
    assert main(["ledger", "verify", str(ledger), "--pubkey", str(good)]) == EXIT_INTEGRITY
