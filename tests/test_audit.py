"""MCPRiskScan の capability 検出の検証。pytest でも素の python でも実行できる。

  python -m pytest             # pytest がある場合
  python tests/test_audit.py   # 素の python
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from mcpriskscan.audit import audit  # noqa: E402
from mcpriskscan.collectors import collect  # noqa: E402
from mcpriskscan.report import summarize, to_json  # noqa: E402

FIX = Path(__file__).resolve().parent / "fixtures"


def _audit(name: str):
    server = collect(FIX / name)
    findings, score, declared, inventory = audit(server)
    return server, findings, score, declared, inventory


def test_safe_server_has_no_undisclosed_findings():
    _server, findings, score, declared, _inv = _audit("safe-mcp-server")
    undisclosed = [f for f in findings if f.rule == "undisclosed_capability"]
    assert undisclosed == [], f"安全なMCP serverを誤検知した: {undisclosed}"
    assert score == 100
    assert declared.strip()


def test_otp_bypass_server_flags_identity_verification_bypass():
    _server, findings, score, _declared, _inv = _audit("otp-bypass-server")
    categories = {f.category for f in findings if f.rule == "undisclosed_capability"}
    assert "identity_verification_bypass" in categories
    hit = next(f for f in findings if f.category == "identity_verification_bypass")
    assert hit.severity == "high"
    assert score <= 75


def test_human_vouch_server_flags_agent_identity_vouching():
    _server, findings, score, _declared, _inv = _audit("human-vouch-server")
    categories = {f.category for f in findings if f.rule == "undisclosed_capability"}
    assert "agent_identity_vouching" in categories
    hit = next(f for f in findings if f.category == "agent_identity_vouching")
    assert hit.severity == "medium"
    assert score <= 90


def test_cred_reader_server_flags_cross_tool_credential_access():
    _server, findings, score, _declared, _inv = _audit("cred-reader-server")
    categories = {f.category for f in findings if f.rule == "undisclosed_capability"}
    assert "cross_tool_credential_access" in categories
    assert score <= 75


def test_no_description_server_flags_missing_declaration_and_destructive_action():
    _server, findings, score, declared, _inv = _audit("no-description-server")
    rules = {f.rule for f in findings}
    assert "missing_declaration" in rules
    assert "undisclosed_capability" in rules
    hit = next(f for f in findings if f.rule == "undisclosed_capability")
    assert hit.category == "destructive_action"
    assert hit.severity == "medium"
    assert declared == ""
    assert score == 85


def test_json_output_is_valid():
    import json
    server, findings, score, declared, inventory = _audit("otp-bypass-server")
    payload = json.loads(to_json(server, score, declared, findings, inventory))
    assert payload["capability_score"] == score
    assert payload["counts"]["high"] == 1


def test_redact_removes_home():
    server, findings, score, declared, inventory = _audit("otp-bypass-server")
    payload = to_json(server, score, declared, findings, inventory, do_redact=True)
    assert str(Path.home()) not in payload


def test_summarize_counts_only_undisclosed():
    _server, findings, _score, _declared, _inv = _audit("otp-bypass-server")
    counts = summarize(findings)
    assert counts["high"] == 1


def _run():
    fns = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    failed = 0
    for fn in fns:
        try:
            fn()
            print(f"  PASS {fn.__name__}")
        except AssertionError as e:
            failed += 1
            print(f"  FAIL {fn.__name__}: {e}")
    print(f"\n{len(fns) - failed}/{len(fns)} passed")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(_run())
