"""Parse authentication logs and summarize failed-login activity.

This is a learning tool, not an intrusion-detection system. It uses simple
patterns and should not be treated as proof that an IP address is malicious.
"""
from __future__ import annotations

from collections import Counter
from dataclasses import asdict, dataclass
from datetime import datetime
from pathlib import Path
import re
from typing import Iterable

# Supports common sshd messages such as:
# Oct 21 09:01:11 host sshd[123]: Failed password for root from 192.0.2.10 port 22 ssh2
FAILED_RE = re.compile(
    r"(?P<timestamp>(?:[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})|"
    r"(?:\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?))?"
    r".*?Failed password for (?:invalid user )?(?P<username>\S+) "
    r"from (?P<ip>\d{1,3}(?:\.\d{1,3}){3})",
    re.IGNORECASE,
)
ACCEPTED_RE = re.compile(r"Accepted (?:password|publickey) for (?P<username>\S+) from (?P<ip>\d{1,3}(?:\.\d{1,3}){3})", re.IGNORECASE)
IP_RE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")


@dataclass(frozen=True)
class FailedLogin:
    line_number: int
    timestamp: str
    username: str
    ip_address: str
    raw_line: str

    def as_dict(self) -> dict:
        return asdict(self)


@dataclass(frozen=True)
class AcceptedLogin:
    line_number: int
    username: str
    ip_address: str
    raw_line: str


@dataclass
class AnalysisResult:
    source_name: str
    total_lines: int
    failed_attempts: list[FailedLogin]
    accepted_attempts: list[AcceptedLogin]
    other_lines: int
    threshold: int

    @property
    def failed_count(self) -> int:
        return len(self.failed_attempts)

    @property
    def accepted_count(self) -> int:
        return len(self.accepted_attempts)

    @property
    def unique_failed_ips(self) -> int:
        return len({event.ip_address for event in self.failed_attempts})

    @property
    def failed_by_ip(self) -> Counter:
        return Counter(event.ip_address for event in self.failed_attempts)

    @property
    def failed_by_user(self) -> Counter:
        return Counter(event.username for event in self.failed_attempts)

    @property
    def flagged_ips(self) -> dict[str, int]:
        """IPs reaching threshold; this is a review signal, not a verdict."""
        return {
            ip: count
            for ip, count in self.failed_by_ip.most_common()
            if count >= self.threshold
        }

    @property
    def alert_count(self) -> int:
        return len(self.flagged_ips)


def is_valid_ipv4(ip: str) -> bool:
    if not IP_RE.fullmatch(ip):
        return False
    try:
        return all(0 <= int(part) <= 255 for part in ip.split("."))
    except ValueError:
        return False


def analyze_lines(lines: Iterable[str], source_name: str = "uploaded log", threshold: int = 3) -> AnalysisResult:
    """Analyze lines from a log source."""
    if threshold < 1:
        raise ValueError("threshold must be at least 1")

    failed: list[FailedLogin] = []
    accepted: list[AcceptedLogin] = []
    total = 0

    for line_number, line in enumerate(lines, start=1):
        total += 1
        clean = line.rstrip("\r\n")
        failed_match = FAILED_RE.search(clean)

        if failed_match:
            ip = failed_match.group("ip")
            if is_valid_ipv4(ip):
                failed.append(
                    FailedLogin(
                        line_number=line_number,
                        timestamp=(failed_match.group("timestamp") or "").strip(),
                        username=failed_match.group("username"),
                        ip_address=ip,
                        raw_line=clean,
                    )
                )
                continue

        accepted_match = ACCEPTED_RE.search(clean)
        if accepted_match:
            ip = accepted_match.group("ip")
            if is_valid_ipv4(ip):
                accepted.append(
                    AcceptedLogin(
                        line_number=line_number,
                        username=accepted_match.group("username"),
                        ip_address=ip,
                        raw_line=clean,
                    )
                )

    return AnalysisResult(
        source_name=source_name,
        total_lines=total,
        failed_attempts=failed,
        accepted_attempts=accepted,
        other_lines=total - len(failed) - len(accepted),
        threshold=threshold,
    )


def analyze_file(path: str | Path, threshold: int = 3) -> AnalysisResult:
    """Read and analyze a UTF-8 text log file."""
    file_path = Path(path)
    if not file_path.is_file():
        raise FileNotFoundError(f"Log file does not exist: {file_path}")
    with file_path.open("r", encoding="utf-8", errors="replace") as handle:
        return analyze_lines(handle, source_name=file_path.name, threshold=threshold)
