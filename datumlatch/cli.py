"""Open-source command-line interface for DatumLatch."""

from __future__ import annotations

import json
from enum import Enum
from pathlib import Path
from typing import Optional

import typer
from rich.console import Console
from rich.markup import escape
from rich.table import Table

from datumlatch import __version__
from datumlatch.evidence_bundle import build_evidence_manifest, write_evidence_bundle
from datumlatch.models import ProScanReport, Severity
from datumlatch.sarif_report import write_sarif_report
from datumlatch.scanner import resolve_commit_state, scan_workspace
from datumlatch.workspace_sbom import write_workspace_spdx_sbom

app = typer.Typer(
    help="DatumLatch: Open-Source Air-Gapped ROS 2 System-Contract & SBOM Verifier (Apache-2.0).",
    no_args_is_help=True,
)
console = Console()


@app.command()
def version() -> None:
    """Show installed DatumLatch version."""
    typer.echo(f"datumlatch {__version__}")


class OutputFormat(str, Enum):
    TERMINAL = "terminal"
    JSON = "json"
    MARKDOWN = "markdown"


def _print_terminal(report: ProScanReport) -> None:
    console.print(
        f"[bold]DatumLatch[/bold] scanned [cyan]{report.files_scanned}[/cyan] file(s) | "
        f"[cyan]{report.endpoints_analyzed}[/cyan] ROS 2 endpoint(s) | "
        f"[cyan]{report.launch_nodes_analyzed}[/cyan] launch node(s) | "
        f"[cyan]{len(report.urdf.links)}[/cyan] URDF link(s)."
    )
    if report.suppressed_findings:
        console.print(f"[dim]Suppressed via inline datumlatch-ignore: {len(report.suppressed_findings)} finding(s).[/dim]")
    for w in report.warnings:
        console.print(f"[yellow]Notice:[/yellow] {escape(w)}")
    if not report.findings:
        console.print("[green]PASS:[/green] 0 active contract violations found.")
        return

    table = Table(title="DatumLatch Contract Findings", show_lines=True)
    table.add_column("Sev", style="bold")
    table.add_column("Rule")
    table.add_column("Domain")
    table.add_column("Location")
    table.add_column("Message & Fix")

    sev_color = {
        Severity.CRITICAL: "red",
        Severity.HIGH: "bright_red",
        Severity.MEDIUM: "yellow",
        Severity.LOW: "blue",
    }
    for f in report.findings:
        c = sev_color[f.severity]
        loc = f"{Path(f.file_path).name}:{f.line}"
        if f.peer_location:
            loc += f"\n(peer: {Path(f.peer_location).name})"
        table.add_row(
            f"[{c}]{f.severity.value.upper()}[/{c}]",
            f.rule_id,
            f.domain.value,
            escape(loc),
            f"{escape(f.message)}\n[dim]Fix: {escape(f.suggestion)}[/dim]",
        )
    console.print(table)


@app.command()
def scan(
    path: Path = typer.Argument(..., exists=True, help="ROS 2 repository or package directory to verify."),
    format: OutputFormat = typer.Option(OutputFormat.TERMINAL, "--format", "-f", help="Output format."),
    evidence_out: Optional[str] = typer.Option(None, "--evidence-out", help="Write deterministic SHA-256 verification pack to directory."),
    sarif_out: Optional[str] = typer.Option(None, "--sarif-out", help="Write SARIF 2.1.0 report for GitHub Code Scanning / GitLab."),
    commit_sha: str = typer.Option("HEAD", "--commit-sha", help="Git commit SHA embedded into the evidence manifest."),
    include_tests: bool = typer.Option(False, "--include-tests", help="Include test directories in scan."),
    sarif_include_suppressed: bool = typer.Option(
        False,
        "--sarif-include-suppressed",
        help="Include inline-suppressed findings with SARIF suppressions (status=accepted) in SARIF results.",
    ),
    fail_on_blocking: bool = typer.Option(True, "--fail-on-blocking/--no-fail-on-blocking", help="Exit 1 when CRITICAL/HIGH findings exist."),
) -> None:
    """Verify Launch <-> YAML <-> URDF <-> ros2_control, DDS QoS, and Humble->Jazzy/Lyrical migration contracts."""
    report = scan_workspace(path, include_tests=include_tests)
    resolved_sha, git_dirty = resolve_commit_state(path, commit_sha)

    if sarif_out and sarif_out.strip():
        s_path = write_sarif_report(
            report,
            Path(sarif_out.strip()),
            include_suppressed=sarif_include_suppressed,
        )
        if format == OutputFormat.TERMINAL:
            console.print(f"[cyan]SARIF 2.1.0 written:[/cyan] {s_path}")

    if evidence_out and evidence_out.strip():
        paths = write_evidence_bundle(
            report,
            Path(evidence_out.strip()),
            commit_sha=resolved_sha,
            git_dirty=git_dirty,
        )
        if format == OutputFormat.TERMINAL:
            console.print(f"[cyan]Evidence Pack written:[/cyan] {paths['manifest']} & {paths['report']}")

    if format == OutputFormat.JSON:
        manifest = build_evidence_manifest(
            report,
            commit_sha=resolved_sha,
            git_dirty=git_dirty,
        )
        typer.echo(json.dumps(manifest, indent=2, ensure_ascii=False))
    elif format == OutputFormat.MARKDOWN:
        typer.echo(
            f"Gate: {'FAIL' if report.blocking_count else 'PASS'} | "
            f"Findings: {len(report.findings)} (blocking: {report.blocking_count}, suppressed: {len(report.suppressed_findings)})"
        )
        for f in report.findings:
            typer.echo(f"- **{f.severity.value.upper()}** `{f.rule_id}` `{Path(f.file_path).name}:{f.line}`: {f.message}")
    else:
        _print_terminal(report)

    if fail_on_blocking and report.blocking_count > 0:
        raise typer.Exit(code=1)


@app.command()
def sbom(
    path: Path = typer.Argument(..., exists=True, help="ROS 2 workspace root to inspect for package.xml and Python manifests."),
    out: Path = typer.Option(Path("workspace.spdx.json"), "--out", "-o", help="Output SPDX 2.3 JSON file path."),
    commit_sha: str = typer.Option("HEAD", "--commit-sha", help="Git commit SHA recorded in SPDX metadata."),
) -> None:
    """Generate an SPDX 2.3 JSON Software Bill of Materials (SBOM) for a ROS 2 workspace."""
    resolved_sha, _ = resolve_commit_state(path, commit_sha)
    written = write_workspace_spdx_sbom(path, out, commit_sha=resolved_sha)
    console.print(f"[cyan]Workspace SPDX 2.3 SBOM written:[/cyan] {written}")


if __name__ == "__main__":
    app()
