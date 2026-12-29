"""Cấu trúc dữ liệu cho lỗ hổng phát hiện được và báo cáo quét."""
from __future__ import annotations

from dataclasses import asdict, dataclass, field

from models.target import Endpoint

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


@dataclass(slots=True)
class Finding:
    vuln_type: str
    cwe: str
    severity: str
    method: str
    url: str
    parameter: str = ""
    payload: str = ""
    technique: str = ""
    evidence: str = ""
    confidence: str = "high"
    request_excerpt: str = ""
    response_excerpt: str = ""
    risk_score: float = 0.0
    risk_level: str = ""

    @property
    def dedupe_key(self) -> tuple[str, str, str, str]:
        return (self.url, self.method, self.parameter, self.vuln_type)

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass(slots=True)
class ScanReport:
    target: str
    mode: str
    started_at: str
    duration_s: float = 0.0
    request_count: int = 0
    endpoints: list[Endpoint] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    stop_reason: str = ""
    notes: list[str] = field(default_factory=list)

    def add_finding(self, finding: Finding) -> None:
        if any(f.dedupe_key == finding.dedupe_key for f in self.findings):
            return
        self.findings.append(finding)

    def sorted_findings(self) -> list[Finding]:
        return sorted(
            self.findings,
            key=lambda f: (SEVERITY_ORDER.get(f.severity, 9), f.url, f.parameter),
        )

    def summary(self) -> dict:
        by_severity: dict[str, int] = {}
        for finding in self.findings:
            by_severity[finding.severity] = by_severity.get(finding.severity, 0) + 1
        return {
            "target": self.target,
            "mode": self.mode,
            "started_at": self.started_at,
            "duration_s": round(self.duration_s, 3),
            "request_count": self.request_count,
            "endpoint_count": len(self.endpoints),
            "finding_count": len(self.findings),
            "by_severity": by_severity,
            "stop_reason": self.stop_reason,
        }

    def to_dict(self) -> dict:
        return {
            "summary": self.summary(),
            "notes": self.notes,
            "endpoints": [e.to_dict() for e in self.endpoints],
            "findings": [f.to_dict() for f in self.sorted_findings()],
        }
