import re
from datetime import datetime, timezone
from pathlib import Path

SSH_PATTERN = re.compile(
    r"^(?P<ts>(?:\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})?|[A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2}))"
    r".*?sshd\[\d+\]:\s+(?P<status>Failed|Accepted)\s+(?:password|publickey)\s+for\s+(?:invalid user\s+)?(?P<user>\S+)\s+from\s+(?P<ip>\d+\.\d+\.\d+\.\d+)"
)


def _parse_timestamp(raw_ts: str, default_year: int) -> datetime:
    if "T" in raw_ts:
        return datetime.fromisoformat(raw_ts.replace("Z", "+00:00"))
    dt = datetime.strptime(f"{default_year} {raw_ts}", "%Y %b %d %H:%M:%S")
    return dt.replace(tzinfo=timezone.utc)


def parse_auth_log(file_path: Path, year: int = 2026) -> list[dict]:
    events = []
    with file_path.open("r", encoding="utf-8", errors="replace") as f:
        for line in f:
            match = SSH_PATTERN.search(line.strip())
            if not match:
                continue
            dt = _parse_timestamp(match.group("ts"), year)
            status = match.group("status").lower()
            action = "ssh_failed" if status == "failed" else "ssh_accepted"
            events.append(
                {
                    "timestamp": dt.isoformat(),
                    "epoch": dt.timestamp(),
                    "src_ip": match.group("ip"),
                    "username": match.group("user"),
                    "action": action,
                    "source_file": str(file_path.name),
                }
            )
    return events
