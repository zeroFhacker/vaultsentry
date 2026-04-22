"""VaultSentry — Scan Engine"""
from __future__ import annotations
import logging
from datetime import datetime
from vaultsentry.models import ScanReport, Severity
from vaultsentry.scanners.entropy_scanner import EntropyScannerModule
from vaultsentry.scanners.pattern_scanner import PatternScannerModule
from vaultsentry.scanners.git_archaeologist import GitArchaeologistModule

logger = logging.getLogger("vaultsentry.engine")

RISK_THRESHOLDS = [
    (80, "CRITICAL"),
    (60, "HIGH"),
    (40, "MEDIUM"),
    (10, "LOW"),
    (0,  "CLEAN"),
]


def run_scan(
    target_path: str,
    config: dict,
    scanners: list[str] | None = None,
    include_history: bool = False,
) -> ScanReport:
    report = ScanReport(
        target_path=target_path,
        scan_start=datetime.utcnow(),
    )

    selected = scanners or ["entropy", "pattern"]
    if include_history:
        selected.append("git")

    scanner_map = {
        "entropy": EntropyScannerModule,
        "pattern": PatternScannerModule,
        "git": GitArchaeologistModule,
    }

    for name in selected:
        cls = scanner_map.get(name)
        if not cls:
            logger.warning(f"Unknown scanner: {name}")
            continue
        scanner = cls(config=config, report=report, target_path=target_path)
        result = scanner.safe_run()
        if result:
            report.add_scanner_result(result)

    # Compute risk score
    findings = report.all_findings()
    score = 0
    score += len(report.findings_by_severity(Severity.CRITICAL)) * 25
    score += len(report.findings_by_severity(Severity.HIGH)) * 12
    score += len(report.findings_by_severity(Severity.MEDIUM)) * 5
    score += len(report.findings_by_severity(Severity.LOW)) * 2
    report.risk_score = min(100, score)

    for threshold, label in RISK_THRESHOLDS:
        if report.risk_score >= threshold:
            report.risk_label = label
            break

    report.scan_end = datetime.utcnow()
    logger.info(
        f"Scan complete — {report.total_findings} findings, "
        f"risk: {report.risk_score}/100 ({report.risk_label})"
    )
    return report
