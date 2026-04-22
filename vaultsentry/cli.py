"""VaultSentry — CLI"""
from __future__ import annotations
import logging
import sys
from pathlib import Path
import click
import yaml
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from vaultsentry.engine import run_scan
from vaultsentry.models import Severity

console = Console()

BANNER = """[bold yellow]
 __   __           _ _   ____            _              
 \ \ / /_ _ _   _| | |_/ ___|  ___ _ __ | |_ _ __ _   _ 
  \ V / _` | | | | | __\___ \ / _ \ '_ \| __| '__| | | |
   | | (_| | |_| | | |_ ___) |  __/ | | | |_| |  | |_| |
   |_|\__,_|\__,_|_|\__|____/ \___|_| |_|\__|_|   \__, |
                                                    |___/ 
[/bold yellow]
[dim]  Secrets Leakage Scanner — Find what others miss[/dim]
"""


def load_config(path: str) -> dict:
    p = Path(path)
    if not p.exists():
        return {}
    with open(p) as f:
        return yaml.safe_load(f) or {}


@click.group()
def cli():
    """VaultSentry — Secrets leakage scanner."""
    pass


@cli.command()
@click.option("--path", "-p", default=".", help="Path to scan")
@click.option("--include-history", is_flag=True, help="Scan git history")
@click.option("--scanners", default="entropy,pattern", help="Scanners to run")
@click.option("--output", "-o", default="./reports", help="Output directory")
@click.option("--config", default="config.yaml")
@click.option("--ci", is_flag=True, help="CI mode — exit 1 if secrets found")
@click.option("--quiet", is_flag=True)
@click.option("--verbose", "-v", is_flag=True)
def scan(path, include_history, scanners, output, config, ci, quiet, verbose):
    """Scan a directory or repository for leaked secrets."""
    logging.basicConfig(level=logging.DEBUG if verbose else logging.WARNING)

    if not quiet:
        console.print(BANNER)

    cfg = load_config(config)
    scanner_list = [s.strip() for s in scanners.split(",")]

    console.print(f"[bold]Target:[/bold] [cyan]{path}[/cyan]")
    if include_history:
        console.print("[yellow]Git history scan enabled[/yellow]")

    report = run_scan(
        target_path=path,
        config=cfg,
        scanners=scanner_list,
        include_history=include_history,
    )

    if not quiet:
        _print_summary(report)

    # Save report
    from datetime import datetime
    ts = datetime.utcnow().strftime("%Y%m%d_%H%M%S")
    out = Path(output) / f"vaultsentry_{ts}"
    out.mkdir(parents=True, exist_ok=True)

    with open(out / "report.json", "w") as f:
        f.write(report.to_json())

    console.print(f"\n[green]Report saved to[/green] {out}/")

    # CI mode — exit 1 if secrets found
    if ci and report.total_findings > 0:
        console.print(f"\n[red bold]CI: {report.total_findings} secrets found — pipeline FAILED[/red bold]")
        sys.exit(1)


def _print_summary(report):
    color = {
        "CRITICAL": "red", "HIGH": "red", "MEDIUM": "yellow",
        "LOW": "cyan", "CLEAN": "green"
    }.get(report.risk_label, "white")

    console.print(Panel(
        f"[bold {color}]Risk Score: {report.risk_score}/100 — {report.risk_label}[/bold {color}]\n"
        f"Total findings: {report.total_findings} across {report.total_files_scanned} files",
        title="[bold]Scan Complete[/bold]"
    ))

    table = Table(show_header=True, header_style="bold")
    table.add_column("Scanner")
    table.add_column("Files Scanned")
    table.add_column("Findings")

    for sr in report.scanner_results:
        color = "red" if sr.finding_count > 0 else "green"
        table.add_row(
            sr.scanner_name,
            str(sr.files_scanned),
            f"[{color}]{sr.finding_count}[/{color}]",
        )
    console.print(table)

    crits = report.findings_by_severity(Severity.CRITICAL)
    if crits:
        console.print(f"\n[red bold]CRITICAL findings:[/red bold]")
        for f in crits[:5]:
            console.print(f"  [{f.source.value}] {f.file_path}:{f.line_number} — {f.description[:80]}")


@cli.command(name="install-hook")
def install_hook():
    """Install VaultSentry as a git pre-commit hook."""
    hook_path = Path(".git/hooks/pre-commit")
    if not Path(".git").exists():
        console.print("[red]Not a git repository[/red]")
        return

    hook_content = """#!/bin/sh
echo "[VaultSentry] Scanning staged files..."
python -m vaultsentry.cli scan --path . --ci --quiet
if [ $? -ne 0 ]; then
    echo "[VaultSentry] Secrets detected — commit blocked"
    exit 1
fi
"""
    with open(hook_path, "w") as f:
        f.write(hook_content)
    hook_path.chmod(0o755)
    console.print("[green]Pre-commit hook installed successfully![/green]")
    console.print("VaultSentry will now scan every commit automatically.")


if __name__ == "__main__":
    cli()
