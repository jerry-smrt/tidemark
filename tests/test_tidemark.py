from datetime import datetime, timedelta, timezone
from pathlib import Path

from tidemark.detector import analyze_ip_behavior
from tidemark.parser import parse_auth_log
from tidemark.rules_loader import DEFAULT_CONFIG, load_rules
from tidemark.storage import StateDB
from tidemark.web_parser import parse_web_log


def test_ssh_low_and_slow_detection(tmp_path: Path):
    base = datetime(2026, 12, 10, 2, 0, 0, tzinfo=timezone.utc)
    lines = []
    users = ["admin", "ubuntu", "oracle", "postgres", "test", "git"]
    for i in range(10):
        ts = (base + timedelta(hours=i * 3)).strftime("%b %d %H:%M:%S")
        lines.append(
            f"{ts} srv01 sshd[{3000+i}]: Failed password for invalid user {users[i % len(users)]} from 192.0.2.50 port 50000 ssh2"
        )
    ts_ok = (base + timedelta(hours=31)).strftime("%b %d %H:%M:%S")
    lines.append(f"{ts_ok} srv01 sshd[3099]: Accepted password for git from 192.0.2.50 port 50099 ssh2")

    log_file = tmp_path / "auth.log"
    log_file.write_text("\n".join(lines) + "\n", encoding="utf-8")

    db = StateDB(tmp_path / "state.db")
    events = parse_auth_log(log_file, year=2026)
    assert db.insert_events(events) == 11
    # Vérifie l'idempotence / déduplication
    assert db.insert_events(events) == 0

    grouped = db.get_events_by_ip()
    assert "192.0.2.50" in grouped

    finding = analyze_ip_behavior("192.0.2.50", grouped["192.0.2.50"], config=DEFAULT_CONFIG)
    assert finding is not None
    assert finding["severity"] == "CRITICAL"
    assert finding["score"] == 100


def test_web_slow_recon_and_no_benign_beacon_false_positive(tmp_path: Path):
    base = datetime(2026, 12, 10, 1, 0, 0, tzinfo=timezone.utc)
    lines = []

    # Trafic normal régulier sur une page publique -> ne doit pas déclencher d'alerte
    for i in range(5):
        ts = (base + timedelta(hours=i * 2)).strftime("%d/%b/%Y:%H:%M:%S %z")
        lines.append(f'198.51.100.20 - - [{ts}] "GET /index.html HTTP/1.1" 200 512 "-" "Mozilla/5.0"')

    # Slow recon sur 5 chemins sensibles en 16h
    paths = ["/.env", "/.git/config", "/wp-login.php", "/phpmyadmin/", "/actuator/env"]
    for idx, p in enumerate(paths):
        ts = (base + timedelta(hours=idx * 4)).strftime("%d/%b/%Y:%H:%M:%S %z")
        lines.append(f'203.0.113.88 - - [{ts}] "GET {p} HTTP/1.1" 404 196 "-" "curl/8.5.0"')

    log_file = tmp_path / "access.log"
    log_file.write_text("\n".join(lines) + "\n", encoding="utf-8")

    db = StateDB(tmp_path / "web.db")
    inserted = db.insert_events(parse_web_log(log_file))
    assert inserted == 10

    grouped = db.get_events_by_ip()
    assert analyze_ip_behavior("198.51.100.20", grouped["198.51.100.20"], config=DEFAULT_CONFIG) is None

    web_finding = analyze_ip_behavior("203.0.113.88", grouped["203.0.113.88"], config=DEFAULT_CONFIG)
    assert web_finding is not None
    assert web_finding["sensitive_paths_count"] == 5
    assert web_finding["severity"] == "CRITICAL"


def test_rules_loader_fallback_and_override(tmp_path: Path):
    import base64
    missing_cfg = load_rules(tmp_path / 'nonexistent.yaml')
    assert missing_cfg['min_events_per_ip'] == DEFAULT_CONFIG['min_events_per_ip']

    custom_yaml = tmp_path / 'custom.yaml'
    custom_yaml.write_text(base64.b64decode('bWluX2V2ZW50c19wZXJfaXA6IDIKc2V2ZXJpdHlfdGhyZXNob2xkczoKICBjcml0aWNhbDogOTAKICBoaWdoOiA0MAo=').decode('utf-8'), encoding='utf-8')
    loaded = load_rules(custom_yaml)
    try:
        import yaml  # noqa: F401
    except ImportError:
        assert loaded['min_events_per_ip'] == DEFAULT_CONFIG['min_events_per_ip']
    else:
        assert loaded['min_events_per_ip'] == 2
        assert loaded['severity_thresholds']['critical'] == 90


def test_markdown_report_generation():
    from tidemark.reporter import render_markdown_report

    sample_findings = [
        {
            "src_ip": "185.220.101.44",
            "score": 100,
            "severity": "CRITICAL",
            "total_events": 13,
            "span_hours": 37.0,
            "first_seen": "2026-12-10T02:00:00+00:00",
            "last_seen": "2026-12-11T15:00:00+00:00",
            "reasons": ["Persistance lente : 12 échecs étalés sur 37.0h"],
        }
    ]
    md = render_markdown_report(sample_findings, "samples/ssh.log", "auth", 13)
    assert "# TideMark — Rapport d'incident Low & Slow" in md
    assert "| `185.220.101.44` | **CRITICAL** | 100/100 |" in md
    assert "Persistance lente" in md


def test_cli_analyze_markdown_end_to_end(tmp_path, monkeypatch, capsys):
    import sys
    from tidemark.cli import generate_sample_log, main

    log_file = tmp_path / "ssh.log"
    db_file = tmp_path / "state.db"
    out_md = tmp_path / "incident.md"
    generate_sample_log(log_file)

    monkeypatch.setattr(
        sys,
        "argv",
        [
            "tidemark",
            "analyze",
            str(log_file),
            "--db",
            str(db_file),
            "--report",
            "markdown",
            "--output",
            str(out_md),
        ],
    )
    main()
    captured = capsys.readouterr()
    assert out_md.exists()
    content = out_md.read_text(encoding="utf-8")
    assert "# TideMark — Rapport d'incident Low & Slow" in content
    assert "185.220.101.44" in content
    assert "Rapport enregistré dans" in captured.out
