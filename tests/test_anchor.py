"""Ledger anchors: the head signed with Sigstore, so a removed tail is caught without --expect-head.

The fake Sigstore below plays both parts Sigstore plays for real: a CA that
binds the signature to an identity, and a log that stamps the signing time.
The time is inside what the CA signs, so the signer cannot choose it.
"""

import base64
import json
from datetime import datetime, timedelta, timezone

import pytest

from modeloath import cli
from modeloath.anchor import anchor_ledger, check_anchors, default_anchors_path, ledger_head
from modeloath.attest import append_to_ledger, verify_ledger
from modeloath.errors import ManifestError
from modeloath.keyless import GITHUB_ACTIONS_ISSUER, SigstoreSigner, SigstoreTrust
from modeloath.signing import generate_private_key, save_public_key

WORKFLOW = "https://github.com/acme/models/.github/workflows/eval.yml@refs/heads/main"
NOW = datetime(2026, 12, 11, 12, 0, tzinfo=timezone.utc)
WEEK = timedelta(days=7)
_CA = generate_private_key()
CLOCK = {"now": NOW}  # what the fake log stamps


def _statement(identity, issuer, when, payload):
    return json.dumps([identity, issuer, when]).encode() + b"\n" + payload


def fake_sign(identity=WORKFLOW, issuer=GITHUB_ACTIONS_ISSUER):
    def sign(payload: bytes):
        when = CLOCK["now"].isoformat()
        signature = _CA.sign(_statement(identity, issuer, when, payload))
        bundle = {"cert": {"identity": identity, "issuer": issuer}, "time": when, "sig": base64.b64encode(signature).decode()}
        return bundle, identity, issuer

    return sign


def fake_verify(payload, bundle, identity, issuer):
    cert = bundle["cert"]
    _CA.public_key().verify(
        base64.b64decode(bundle["sig"]), _statement(cert["identity"], cert["issuer"], bundle["time"], payload)
    )
    if (cert["identity"], cert["issuer"]) != (identity, issuer):
        raise ValueError(f"certificate identity {cert['identity']} is not {identity}")
    return datetime.fromisoformat(bundle["time"])


def signer(identity=WORKFLOW):
    return SigstoreSigner(sign_function=fake_sign(identity))


def trust(identity=WORKFLOW, verify=fake_verify):
    return SigstoreTrust(identity, GITHUB_ACTIONS_ISSUER, verify_function=verify)


@pytest.fixture(autouse=True)
def clock():
    CLOCK["now"] = NOW
    yield CLOCK


@pytest.fixture
def runner():
    return generate_private_key()


@pytest.fixture
def ledger(tmp_path, runner):
    path = tmp_path / "runs.jsonl"
    for i in range(3):
        append_to_ledger(path, {"run": i}, runner)
    return path


def add_run(ledger, runner, n=1):
    start = len(ledger.read_text().splitlines())
    for i in range(n):
        append_to_ledger(ledger, {"run": start + i}, runner)


def cut(ledger, keep):
    lines = ledger.read_text(encoding="utf-8").splitlines(keepends=True)
    ledger.write_text("".join(lines[:keep]), encoding="utf-8")


def check(ledger, runner, now=NOW, max_age=WEEK, anchors=None, verify=fake_verify, identity=WORKFLOW):
    hashes = verify_ledger(ledger, runner.public_key()).hashes
    return check_anchors(anchors or default_anchors_path(ledger), hashes, trust(identity, verify), max_age, now)


# -- what anchors catch ----------------------------------------------------


def test_anchored_ledger_passes(ledger, runner):
    anchor = anchor_ledger(ledger, signer())
    assert anchor["anchor"]["entries"] == 3
    report = check(ledger, runner, now=NOW + timedelta(hours=2))
    assert report.ok and report.newest_entries == 3
    assert "covering 3 of 3 entries" in report.notes[0]


def test_removed_tail_is_caught_without_expect_head(ledger, runner):
    anchor_ledger(ledger, signer())
    cut(ledger, 2)
    assert verify_ledger(ledger, runner.public_key()).ok  # the chain alone cannot tell
    report = check(ledger, runner)
    assert not report.ok and "the tail was removed" in report.errors[0]


def test_removing_the_tail_and_its_anchor_leaves_an_old_anchor(ledger, runner, clock):
    anchor_ledger(ledger, signer())  # day 0: 3 entries
    clock["now"] = NOW + timedelta(days=9)
    add_run(ledger, runner, 2)
    anchor_ledger(ledger, signer())  # day 9: 5 entries
    anchors = default_anchors_path(ledger)
    cut(ledger, 3)
    cut(anchors, 1)  # both tails gone: what is left is consistent, but old
    report = check(ledger, runner, now=NOW + timedelta(days=10))
    assert not report.ok and "the newest anchor is 10 days old" in report.errors[0]


def test_cut_and_anchored_again_is_caught_while_the_old_anchor_is_there(ledger, runner, clock):
    add_run(ledger, runner, 2)
    anchor_ledger(ledger, signer())  # 5 entries
    cut(ledger, 3)
    clock["now"] = NOW + timedelta(hours=1)
    anchor_ledger(ledger, signer())  # 3 entries, later
    report = check(ledger, runner, now=NOW + timedelta(hours=2))
    assert not report.ok
    assert any("the tail was removed" in e for e in report.errors)
    assert any("fewer than the 5 anchored" in e for e in report.errors)


def test_rewritten_history_is_caught(ledger, runner, tmp_path):
    anchor_ledger(ledger, signer())
    other = tmp_path / "other.jsonl"
    for i in range(3):
        append_to_ledger(other, {"run": i, "edited": True}, runner)  # a whole new, valid chain
    ledger.write_text(other.read_text(encoding="utf-8"), encoding="utf-8")
    assert verify_ledger(ledger, runner.public_key()).ok
    report = check(ledger, runner)
    assert not report.ok and "history was rewritten" in report.errors[0]


def test_old_anchor_fails_even_when_everything_matches(ledger, runner):
    anchor_ledger(ledger, signer())
    report = check(ledger, runner, now=NOW + timedelta(days=8))
    assert not report.ok and "at most 7 days is allowed" in report.errors[0]


def test_entries_after_the_newest_anchor_are_reported(ledger, runner):
    anchor_ledger(ledger, signer())
    add_run(ledger, runner, 2)
    report = check(ledger, runner)
    assert report.ok and "2 newer entries are not anchored yet" in report.notes[1]


# -- anchors that cannot be trusted -----------------------------------------


def test_anchor_by_another_identity_is_refused(ledger, runner):
    anchor_ledger(ledger, signer("mallory@example.com"))
    report = check(ledger, runner)
    assert not report.ok and "Sigstore verification failed" in report.signature_errors[0]


def test_edited_anchor_is_refused(ledger, runner):
    anchor_ledger(ledger, signer())
    anchors = default_anchors_path(ledger)
    anchor = json.loads(anchors.read_text(encoding="utf-8"))
    anchor["anchor"]["entries"] = 1  # pretend fewer entries were anchored
    anchors.write_text(json.dumps(anchor) + "\n", encoding="utf-8")
    assert not check(ledger, runner).ok


def test_time_chosen_by_the_signer_is_refused(ledger, runner):
    anchor_ledger(ledger, signer())
    anchors = default_anchors_path(ledger)
    anchor = json.loads(anchors.read_text(encoding="utf-8"))
    anchor["signature"]["bundle"]["time"] = (NOW + timedelta(days=30)).isoformat()
    anchors.write_text(json.dumps(anchor) + "\n", encoding="utf-8")
    report = check(ledger, runner, now=NOW + timedelta(days=30))
    assert not report.ok and report.signature_errors


def test_anchor_without_a_verified_time_is_refused(ledger, runner):
    anchor_ledger(ledger, signer())

    def no_time(*args):
        fake_verify(*args)

    report = check(ledger, runner, verify=no_time)
    assert not report.ok and "did not give a verified signing time" in report.signature_errors[0]


def test_anchor_from_the_future_is_refused(ledger, runner, clock):
    clock["now"] = NOW + timedelta(hours=1)
    anchor_ledger(ledger, signer())
    report = check(ledger, runner, now=NOW)
    assert not report.ok and "in the future" in report.errors[0]


def test_anchors_need_a_sigstore_identity(ledger, runner):
    anchor_ledger(ledger, signer())
    hashes = verify_ledger(ledger, runner.public_key()).hashes
    report = check_anchors(default_anchors_path(ledger), hashes, runner.public_key(), WEEK, NOW)
    assert not report.ok and "Sigstore identity" in report.signature_errors[0]


@pytest.mark.parametrize(
    "line",
    [
        "{",
        "[]",
        '{"anchor": {"type": "modeloath-ledger-anchor/v1", "entries": 0, "head": "00"}}',
        '{"anchor": {"type": "modeloath-ledger-anchor/v1", "entries": true, "head": "00"}}',
        '{"anchor": {"type": "something-else", "entries": 1, "head": "00"}}',
    ],
)
def test_broken_anchor_lines_fail(ledger, runner, line):
    anchor_ledger(ledger, signer())
    anchors = default_anchors_path(ledger)
    anchors.write_text(anchors.read_text(encoding="utf-8") + line + "\n", encoding="utf-8")
    report = check(ledger, runner)
    assert not report.ok and "not a valid ledger anchor" in report.errors[0]


def test_missing_or_empty_anchors_file_fails(ledger, runner):
    anchors = default_anchors_path(ledger)
    assert "not found" in check(ledger, runner).errors[0]
    anchors.write_text("\n", encoding="utf-8")
    assert "has no anchors" in check(ledger, runner).errors[0]


# -- anchoring -------------------------------------------------------------


def test_default_anchors_path(tmp_path):
    assert default_anchors_path(tmp_path / "runs.jsonl").name == "runs.anchors.jsonl"
    assert default_anchors_path(tmp_path / "ledger").name == "ledger.anchors.jsonl"


def test_nothing_to_anchor(tmp_path):
    with pytest.raises(ManifestError, match="not found"):
        ledger_head(tmp_path / "missing.jsonl")
    (tmp_path / "empty.jsonl").write_text("")
    with pytest.raises(ManifestError, match="empty"):
        ledger_head(tmp_path / "empty.jsonl")


def test_check_timed_ignores_a_time_that_is_not_one():
    block = signer().sign_block({"x": 1})
    assert trust(verify=lambda *a: "2026-12-11").check_timed(block, {"x": 1}) == (None, None)


# -- command line ----------------------------------------------------------


@pytest.fixture
def fake_cli(monkeypatch, clock):
    class Token:
        identity = WORKFLOW

    clock["now"] = datetime.now(timezone.utc)
    monkeypatch.setattr(cli, "obtain_identity_token", lambda **kw: Token())
    monkeypatch.setattr(cli, "SigstoreSigner", lambda token, staging=False: signer())
    monkeypatch.setattr(
        cli,
        "SigstoreTrust",
        lambda identity, issuer, staging=False, offline=False: SigstoreTrust(identity, issuer, verify_function=fake_verify),
    )


def verify_args(ledger, pub, identity=WORKFLOW, age="7d"):
    return [
        "ledger", "verify", str(ledger), "--pubkey", str(pub),
        "--anchors", str(default_anchors_path(ledger)),
        "--anchor-identity", identity, "--anchor-oidc-issuer", GITHUB_ACTIONS_ISSUER, "--anchor-max-age", age,
    ]  # fmt: skip


def test_cli_anchor_and_verify(ledger, runner, tmp_path, fake_cli, capsys):
    pub = tmp_path / "runner.pub"
    save_public_key(runner.public_key(), pub)
    assert cli.main(["ledger", "anchor", str(ledger), "--no-browser"]) == cli.EXIT_OK
    out = capsys.readouterr()
    assert "anchored" in out.out and "3 entries" in out.out and "PUBLIC" in out.err
    assert cli.main(verify_args(ledger, pub)) == cli.EXIT_OK
    assert "anchors   : OK" in capsys.readouterr().out
    cut(ledger, 2)
    assert cli.main(verify_args(ledger, pub)) == cli.EXIT_INTEGRITY
    out = capsys.readouterr().out
    assert "anchors   : FAIL" in out and "the tail was removed" in out and "RESULT: FAIL" in out


def test_cli_wrong_anchor_identity(ledger, runner, tmp_path, fake_cli):
    pub = tmp_path / "runner.pub"
    save_public_key(runner.public_key(), pub)
    cli.main(["ledger", "anchor", str(ledger), "--no-browser"])
    assert cli.main(verify_args(ledger, pub, identity="someone@else.com")) == cli.EXIT_AUTHENTICITY


@pytest.mark.parametrize("drop", ["--anchors", "--anchor-identity", "--anchor-oidc-issuer", "--anchor-max-age"])
def test_cli_anchor_options_go_together(ledger, runner, tmp_path, fake_cli, drop):
    pub = tmp_path / "runner.pub"
    save_public_key(runner.public_key(), pub)
    args = verify_args(ledger, pub)
    i = args.index(drop)
    assert cli.main(args[:i] + args[i + 2 :]) == cli.EXIT_USAGE


def test_cli_anchor_refuses_an_empty_ledger(tmp_path, fake_cli):
    (tmp_path / "runs.jsonl").write_text("")
    assert cli.main(["ledger", "anchor", str(tmp_path / "runs.jsonl"), "--no-browser"]) == cli.EXIT_USAGE
    assert not default_anchors_path(tmp_path / "runs.jsonl").exists()


def test_the_newest_anchor_is_the_one_that_must_be_recent(ledger, runner, clock):
    anchor_ledger(ledger, signer())  # day 0
    clock["now"] = NOW + timedelta(days=20)
    add_run(ledger, runner)
    anchor_ledger(ledger, signer())  # day 20
    report = check(ledger, runner, now=NOW + timedelta(days=21))
    assert report.ok and report.newest_entries == 4


# -- the real Sigstore verifier's time ---------------------------------------


@pytest.fixture
def stub_sigstore(monkeypatch):
    """The real verifier's plumbing, with Sigstore's own checks stubbed out."""
    pytest.importorskip("sigstore")
    import sigstore.models
    import sigstore.verify

    from modeloath import keyless

    state = {"times": [], "fail_time": False}

    class Result:
        def __init__(self, time):
            self.time = time

    class StubVerifier:
        def verify_artifact(self, payload, bundle, policy):
            pass

        def _establish_time(self, bundle):
            if state["fail_time"]:
                raise AttributeError("gone in a newer sigstore")
            return [Result(t) for t in state["times"]]

    monkeypatch.setattr(sigstore.verify.Verifier, "production", classmethod(lambda cls, offline=False: StubVerifier()))
    monkeypatch.setattr(sigstore.models.Bundle, "from_json", classmethod(lambda cls, raw: raw))
    return state, keyless._real_verifier(staging=False, offline=False)


def test_real_verifier_reports_the_earliest_verified_time(stub_sigstore):
    state, verify = stub_sigstore
    state["times"] = [NOW + timedelta(seconds=3), NOW]  # a timestamp authority and the log
    assert verify(b"x", {}, WORKFLOW, GITHUB_ACTIONS_ISSUER) == NOW


@pytest.mark.parametrize("fail", [True, False])
def test_real_verifier_without_a_time_reports_none(stub_sigstore, fail):
    state, verify = stub_sigstore
    state["fail_time"] = fail
    assert verify(b"x", {}, WORKFLOW, GITHUB_ACTIONS_ISSUER) is None
