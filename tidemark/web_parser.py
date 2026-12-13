import re
from datetime import datetime
from pathlib import Path

# Format Combined Nginx / Apache (User-Agent optionnel en fin de ligne) :
# 203.0.113.42 - - [10/Dec/2026:04:15:02 +0000] "GET /.env HTTP/1.1" 404 153 "-" "curl/7.88.1"
WEB_PATTERN = re.compile(
    r"^(?P<ip>\S+)\s+\S+\s+\S+\s+\[(?P<ts>[^\]]+)\]\s+"
    r'"(?P<method>[A-Z]+)\s+(?P<path>\S+)(?:\s+HTTP/[\d.]+)?"\s+'
    r"(?P<status>\d{3})\s+\S+"
    r'(?:\s+"[^"]*"\s+"(?P<ua>[^"]*)")?'
)


def _parse_clf_timestamp(raw_ts: str) -> datetime:
    return datetime.strptime(raw_ts.strip(), "%d/%b/%Y:%H:%M:%S %z")


def parse_web_log(file_path: Path) -> list[dict]:
    events = []
    with file_path.open("r", encoding="utf-8", errors="replace") as f:
        for line in f:
            match = WEB_PATTERN.search(line.strip())
            if not match:
                continue
            dt = _parse_clf_timestamp(match.group("ts"))
            raw_path = match.group("path")
            clean_path = raw_path.split("?", 1)[0]
            status_code = int(match.group("status"))
            action = f"http_{status_code}"
            ua = match.group("ua")
            if ua == "-":
                ua = None

            events.append(
                {
                    "timestamp": dt.isoformat(),
                    "epoch": dt.timestamp(),
                    "src_ip": match.group("ip"),
                    "username": None,
                    "method": match.group("method"),
                    "path": clean_path,
                    "status_code": status_code,
                    "user_agent": ua,
                    "action": action,
                    "source_file": str(file_path.name),
                }
            )
    return events
