"""Tests for SARIF 2.1.0 report serialization and CLI `--sarif-out`."""

import json
from pathlib import Path

from datumlatch.models import (
    ContractDomain,
    ContractFinding,
    ProScanReport,
    Severity,
    URDFTopology,
)
from datumlatch.sarif_report import build_sarif_report, write_sarif_report


def test_sarif_2_1_0_schema_structure_and_peer_locations(tmp_path: Path) -> None:
    report = ProScanReport(
        root_path=str(tmp_path),
        files_scanned=4,
        urdf=URDFTopology(),
        endpoints_analyzed=2,
        launch_nodes_analyzed=1,
        findings=[
            ContractFinding(
                rule_id="PRO-QOS002",
                severity=Severity.HIGH,
                domain=ContractDomain.DDS_QOS,
                file_path=str(tmp_path / "src" / "sub.cpp"),
                line=59,
                peer_location=f"{tmp_path / 'src' / 'pub.cpp'}:293",
                message="Latched-on-change state loss.",
                suggestion="Use transient_local().",
                compliance_clauses=("EU CRA Annex I",),
            )
        ],
    )

    sarif = build_sarif_report(report)
    assert sarif["version"] == "2.1.0"
    assert sarif["$schema"].endswith("sarif-schema-2.1.0.json")
    assert len(sarif["runs"]) == 1

    run = sarif["runs"][0]
    assert run["tool"]["driver"]["name"] == "DatumLatch"
    assert run["tool"]["driver"]["rules"][0]["id"] == "PRO-QOS002"
    assert len(run["results"]) == 1

    result = run["results"][0]
    assert result["ruleId"] == "PRO-QOS002"
    assert result["level"] == "error"
    loc = result["locations"][0]["physicalLocation"]
    assert loc["artifactLocation"]["uri"] == "src/sub.cpp"
    assert loc["region"]["startLine"] == 59
    rel_loc = result["relatedLocations"][0]["physicalLocation"]
    assert result["relatedLocations"][0]["id"] >= 1
    assert result["properties"]["security-severity"] == "7.5"
    assert rel_loc["artifactLocation"]["uri"] == "src/pub.cpp"
    assert rel_loc["region"]["startLine"] == 293

    out_file = write_sarif_report(report, tmp_path / "out" / "datumlatch.sarif")
    parsed = json.loads(out_file.read_text(encoding="utf-8"))
    assert parsed["version"] == "2.1.0"


def test_sarif_peer_location_without_line_on_windows_drive_letter(tmp_path: Path) -> None:
    """Windows path `C:\\repo\\params.yaml` without `:line` must not split on `C:` drive colon."""
    report = ProScanReport(
        root_path=str(tmp_path),
        files_scanned=2,
        urdf=URDFTopology(),
        endpoints_analyzed=0,
        launch_nodes_analyzed=1,
        findings=[
            ContractFinding(
                rule_id="PRO-LC002",
                severity=Severity.HIGH,
                domain=ContractDomain.LAUNCH_YAML,
                file_path=str(tmp_path / "launch" / "app.launch.py"),
                line=12,
                peer_location=r"C:\external\config\params.yaml",
                message="Node mismatch.",
                suggestion="Align node key.",
                compliance_clauses=("EU CRA Annex I",),
            )
        ],
    )
    sarif = build_sarif_report(report)
    rel = sarif["runs"][0]["results"][0]["relatedLocations"][0]["physicalLocation"]
    assert rel["artifactLocation"]["uri"] == "params.yaml"
    assert rel["region"]["startLine"] == 1


def test_inline_datumlatch_ignore_suppresses_finding_and_emits_sarif_suppressions(tmp_path: Path) -> None:
    """`// datumlatch-ignore: PRO-QOS002` suppresses active gate findings while recording SARIF suppressions."""
    from datumlatch.scanner import scan_workspace

    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "pub.cpp").write_text(
        """
void Pub::on_configure() {
  auto q = rclcpp::QoS(1).transient_local().reliable();
  p_ = create_publisher<std_msgs::msg::String>("state", q);
  p_->publish(msg);
}
""",
        encoding="utf-8",
    )
    (tmp_path / "src" / "sub.cpp").write_text(
        """
void Sub::init() {
  // datumlatch-ignore: PRO-QOS002 -- intentional bootstrap probe
  s_ = create_subscription<std_msgs::msg::String>("state", 10, cb);
}
""",
        encoding="utf-8",
    )

    rep = scan_workspace(tmp_path)
    assert rep.findings == []
    assert rep.blocking_count == 0
    assert len(rep.suppressed_findings) == 1
    assert rep.suppressed_findings[0].rule_id == "PRO-QOS002"

    # Default SARIF omits suppressed findings so GitHub/GitLab don't surface open alerts
    sarif_default = build_sarif_report(rep)
    assert sarif_default["runs"][0]["results"] == []

    # Opt-in `--sarif-include-suppressed` exports SARIF suppressions with status=accepted
    sarif_inc = build_sarif_report(rep, include_suppressed=True)
    res0 = sarif_inc["runs"][0]["results"][0]
    assert res0["suppressions"][0]["kind"] == "inSource"
    assert res0["suppressions"][0]["status"] == "accepted"
    assert "intentional bootstrap probe" in res0["suppressions"][0]["justification"]


def test_evidence_manifest_includes_suppressed_details_and_xml_ignore(tmp_path: Path) -> None:
    """XML `<!-- datumlatch-ignore: PRO-QOS005 | ... -->` suppresses XML findings cleanly without invalid XML `--`."""
    from datumlatch.evidence_bundle import build_evidence_manifest
    from datumlatch.scanner import scan_workspace

    (tmp_path / "fastdds.xml").write_text(
        """
<profiles>
  <data_writer profile_name="/scan"><qos><reliability><kind>BEST_EFFORT</kind></reliability></qos></data_writer>
  <!-- datumlatch-ignore: PRO-QOS005 | bench override -->
  <data_reader profile_name="/scan"><qos><reliability><kind>RELIABLE</kind></reliability></qos></data_reader>
</profiles>
""",
        encoding="utf-8",
    )
    rep = scan_workspace(tmp_path)
    assert rep.findings == []
    assert len(rep.suppressed_findings) == 1
    manifest = build_evidence_manifest(rep)
    details = manifest["suppressed_findings_details"]
    assert len(details) == 1  # type: ignore[arg-type]
    assert details[0]["rule_id"] == "PRO-QOS005"  # type: ignore[index]
