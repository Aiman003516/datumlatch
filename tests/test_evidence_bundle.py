"""Tests for deterministic SHA-256 compliance evidence bundle and CLI output."""

import json
from pathlib import Path

from typer.testing import CliRunner

from datumlatch.cli import app
from datumlatch.evidence_bundle import build_evidence_manifest, write_evidence_bundle
from datumlatch.scanner import scan_workspace


def test_evidence_manifest_sha256_is_deterministic_and_cli_gates_cleanly(tmp_path: Path) -> None:
    (tmp_path / "ws" / "src").mkdir(parents=True)
    (tmp_path / "ws" / "src" / "clean_node.cpp").write_text(
        """
void CleanNode::init() {
  pub_ = create_publisher<std_msgs::msg::String>("status", rclcpp::SystemDefaultsQoS());
  sub_ = create_subscription<std_msgs::msg::String>("status", rclcpp::SystemDefaultsQoS(), cb);
}
""",
        encoding="utf-8",
    )

    report = scan_workspace(tmp_path / "ws")
    m1 = build_evidence_manifest(report, commit_sha="abc1234")
    m2 = build_evidence_manifest(report, commit_sha="abc1234")
    assert m1["gate_status"] == "PASS"
    assert m1["manifest_sha256"] == m2["manifest_sha256"]
    assert len(str(m1["manifest_sha256"])) == 64

    out_dir = tmp_path / "evidence"
    written = write_evidence_bundle(report, out_dir, commit_sha="abc1234")
    assert written["manifest"].exists()
    assert written["report"].exists()
    parsed = json.loads(written["manifest"].read_text(encoding="utf-8"))
    assert parsed["manifest_sha256"] == m1["manifest_sha256"]

    runner = CliRunner()
    res = runner.invoke(app, ["scan", str(tmp_path / "ws"), "--evidence-out", str(out_dir)])
    assert res.exit_code == 0
    assert "PASS:" in res.stdout

    # Empty optional paths must not crash, and JSON stdout hash must self-verify
    res_empty = runner.invoke(
        app,
        ["scan", str(tmp_path / "ws" / "src" / "clean_node.cpp"), "--sarif-out", "", "--evidence-out", "", "--format", "json"],
    )
    assert res_empty.exit_code == 0
    from datumlatch.evidence_bundle import _sha256_canonical

    stdout_manifest = json.loads(res_empty.stdout)
    recorded_hash = stdout_manifest.pop("manifest_sha256")
    assert recorded_hash == _sha256_canonical(stdout_manifest)


def test_evidence_manifest_hmac_matches_final_manifest_sha256(tmp_path: Path, monkeypatch) -> None:
    import hashlib
    import hmac

    (tmp_path / "ws" / "src").mkdir(parents=True)
    (tmp_path / "ws" / "src" / "clean_node.cpp").write_text(
        "void f() { auto p = create_publisher<std_msgs::msg::String>(\"t\", 10); }\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("DATUMLATCH_EVIDENCE_HMAC_KEY", "test-ci-signing-secret")
    report = scan_workspace(tmp_path / "ws")
    manifest = build_evidence_manifest(report, commit_sha="deadbeef" * 5)

    expected_hmac = hmac.new(
        b"test-ci-signing-secret",
        str(manifest["manifest_sha256"]).encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    assert manifest["integrity"]["mode"] == "hmac-sha256"
    assert manifest["integrity"]["hmac_sha256"] == expected_hmac
    assert "not qualified under IEC 61508-3 Tool Class T2/T3" in manifest["tool_qualification"]

    runner = CliRunner()
    sbom_out = tmp_path / "ws.spdx.json"
    res_sbom = runner.invoke(app, ["sbom", str(tmp_path / "ws"), "--out", str(sbom_out)])
    assert res_sbom.exit_code == 0
    assert sbom_out.exists()

