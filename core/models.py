
from dataclasses import dataclass, asdict
from typing import Optional


@dataclass
class Finding:
    title: str
    severity: str
    confidence: str
    description: str
    evidence: str
    recommendation: str
    affected_url: str

    def to_dict(self):
        return asdict(self)


@dataclass
class ScanResult:
    target: str
    status_code: Optional[int]
    server: str
    findings: list[Finding]
    scanned_at: str
    hosting_fingerprint: Optional[dict] = None

    def to_dict(self):
        return asdict(self)

