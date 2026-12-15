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


def test_allowlist_suppress_and_dampen():
    from tidemark.rules_loader import _deep_merge

    base_ts = 1765332000.0  # 2026-12-10T02:00:00+00:00
    events = [
        {
            "timestamp": "2026-12-10T02:00:00+00:00",
            "epoch": base_ts + i * 14400,  # toutes les 4h -> 16h sur 5 requêtes
            "src_ip": "198.51.100.42",
            "username": None,
            "method": "GET",
            "path": p,
            "status_code": 404,
            "user_agent": "curl/8.5.0",
            "action": "http_404",
            "source_file": "access.log",
        }
        for i, p in enumerate(
            ["/.env", "/.git/config", "/wp-login.php", "/phpmyadmin", "/admin"]
        )
    ]

    cfg_suppress = _deep_merge(
        DEFAULT_CONFIG,
        {
            "allowlist": {
                "ips": ["198.51.100.0/24"],
                "ip_mode": "suppress",
            }
        },
    )
    assert analyze_ip_behavior("198.51.100.42", events, config=cfg_suppress) is None

    cfg_dampen = _deep_merge(
        DEFAULT_CONFIG,
        {
            "allowlist": {
                "ips": ["198.51.100.0/24"],
                "ip_mode": "dampen",
                "dampen_factor": 0.5,
            }
        },
    )
    res_dampen = analyze_ip_behavior("198.51.100.42", events, config=cfg_dampen)
    assert res_dampen is not None
    # 40 (slow_recon) + 15 (probing) + 30 (beaconing sur intervalle 4h régulier) = 85 -> * 0.5 = 42
    assert res_dampen["score"] == 42
    assert any("atténué" in r.lower() for r in res_dampen["reasons"])


def test_web_ua_rotation_and_static_assets_ignored(tmp_path: Path):
    from datetime import datetime, timedelta, timezone
    from tidemark.storage import StateDB
    from tidemark.web_parser import parse_web_log

    base = datetime(2026, 12, 10, 1, 0, 0, tzinfo=timezone.utc)
    lines = []

    # Assets statiques en 200/304 -> ne doivent pas compter comme chemins sensibles
    assets = ["/app.css", "/main.js", "/logo.png", "/icon.svg", "/font.woff2"]
    for idx, asset in enumerate(assets):
        ts = (base + timedelta(hours=idx * 4)).strftime("%d/%b/%Y:%H:%M:%S %z")
        lines.append(
            f'198.51.100.77 - - [{ts}] "GET {asset} HTTP/1.1" 200 1024 "-" "Mozilla/5.0"'
        )

    assert analyze_ip_behavior.__name__ == "analyze_ip_behavior"

    # Reconnaissance lente sur 4 chemins sensibles avec rotation de User-Agent
    recon_items = [
        ("/.env", "curl/8.5.0"),
        ("/.git/config", "python-requests/2.32.0"),
        ("/wp-login.php", "Mozilla/5.0"),
        ("/admin", "sqlmap/1.8"),
    ]
    recon_lines = []
    for idx, (path, ua) in enumerate(recon_items):
        ts = (base + timedelta(hours=idx * 5)).strftime("%d/%b/%Y:%H:%M:%S %z")
        recon_lines.append(
            f'203.0.113.99 - - [{ts}] "GET {path} HTTP/1.1" 404 200 "-" "{ua}"'
        )

    asset_file = tmp_path / "assets.log"
    asset_file.write_text("\n".join(lines) + "\n", encoding="utf-8")
    db_assets = StateDB(tmp_path / "assets.db")
    db_assets.insert_events(parse_web_log(asset_file))
    grouped_assets = db_assets.get_events_by_ip()
    assert analyze_ip_behavior("198.51.100.77", grouped_assets["198.51.100.77"], config=DEFAULT_CONFIG) is None

    recon_file = tmp_path / "recon.log"
    recon_file.write_text("\n".join(recon_lines) + "\n", encoding="utf-8")
    db_recon = StateDB(tmp_path / "recon.db")
    db_recon.insert_events(parse_web_log(recon_file))
    grouped_recon = db_recon.get_events_by_ip()
    res = analyze_ip_behavior("203.0.113.99", grouped_recon["203.0.113.99"], config=DEFAULT_CONFIG)
    assert res is not None
    # 40 (slow_recon) + 15 (probing) + 15 (ua_rotation) = 70
    assert res["score"] == 70
    assert any("user-agent" in r.lower() for r in res["reasons"])


def test_score_breakdown_consistency():
    from datetime import datetime, timedelta, timezone
    from tidemark.storage import StateDB
    from tidemark.web_parser import parse_web_log

    base = datetime(2026, 12, 10, 1, 0, 0, tzinfo=timezone.utc)
    recon_items = [
        ("/.env", "curl/8.5.0"),
        ("/.git/config", "python-requests/2.32.0"),
        ("/wp-login.php", "Mozilla/5.0"),
        ("/admin", "sqlmap/1.8"),
    ]
    lines = [
        f'203.0.113.101 - - [{(base + timedelta(hours=idx * 5)).strftime("%d/%b/%Y:%H:%M:%S %z")}] "GET {path} HTTP/1.1" 404 200 "-" "{ua}"'
        for idx, (path, ua) in enumerate(recon_items)
    ]

    log_file = Path("/tmp/test_breakdown.log")
    db_file = Path("/tmp/test_breakdown.db")
    try:
        log_file.write_text("\n".join(lines) + "\n", encoding="utf-8")
        db = StateDB(db_file)
        db.insert_events(parse_web_log(log_file))
        grouped = db.get_events_by_ip()
        res = analyze_ip_behavior("203.0.113.101", grouped["203.0.113.101"], config=DEFAULT_CONFIG)
        assert res is not None
        assert "score_breakdown" in res
        assert len(res["score_breakdown"]) >= 2
        assert sum(item["points"] for item in res["score_breakdown"]) == res["score"]
    finally:
        if log_file.exists():
            log_file.unlink()
        if db_file.exists():
            db_file.unlink()


def test_cli_analyze_filters(tmp_path: Path, capsys):
    import sys
    from tidemark import cli

    log_file = tmp_path / "web_filters.log"
    db_file = tmp_path / "web_filters.db"
    base = datetime(2026, 12, 10, 1, 0, 0, tzinfo=timezone.utc)
    lines = []

    # IP 203.0.113.88 : recon lente sur 4 chemins -> score 55 (HIGH)
    for idx, p in enumerate(["/.env", "/.git/config", "/wp-login.php", "/admin"]):
        ts = (base + timedelta(hours=idx * 5)).strftime("%d/%b/%Y:%H:%M:%S %z")
        lines.append(
            f'203.0.113.88 - - [{ts}] "GET {p} HTTP/1.1" 404 200 "-" "curl/8.5.0"'
        )

    log_file.write_text("\n".join(lines) + "\n", encoding="utf-8")

    # Filtre --ip non correspondant -> liste vide
    sys.argv = [
        "tidemark",
        "analyze",
        str(log_file),
        "--format",
        "web",
        "--db",
        str(db_file),
        "--ip",
        "198.51.100.10",
        "--json",
    ]
    cli.main()
    out_other_ip = capsys.readouterr().out
    assert out_other_ip.strip() == "[]"

    # Filtre --min-score trop élevé -> liste vide
    sys.argv = [
        "tidemark",
        "analyze",
        str(log_file),
        "--format",
        "web",
        "--db",
        str(db_file),
        "--min-score",
        "90",
        "--json",
    ]
    cli.main()
    out_high_score = capsys.readouterr().out
    assert out_high_score.strip() == "[]"

    # Filtres --ip + --severity HIGH + --min-score 50 -> retourne 203.0.113.88
    sys.argv = [
        "tidemark",
        "analyze",
        str(log_file),
        "--format",
        "web",
        "--db",
        str(db_file),
        "--ip",
        "203.0.113.88",
        "--severity",
        "HIGH",
        "--min-score",
        "50",
        "--json",
    ]
    cli.main()
    out_match = capsys.readouterr().out
    import json

    parsed = json.loads(out_match)
    assert len(parsed) == 1
    assert parsed[0]["src_ip"] == "203.0.113.88"


def test_rules_loader_invalid_config_raises(tmp_path: Path):
    import pytest
    from tidemark.rules_loader import load_rules

    bad_mode = tmp_path / "bad_mode.yaml"
    bad_mode.write_text("allowlist:\n  ip_mode: ignore_all\n", encoding="utf-8")
    with pytest.raises(ValueError):
        load_rules(bad_mode)

    bad_thresholds = tmp_path / "bad_thresholds.yaml"
    bad_thresholds.write_text(
        "severity_thresholds:\n  high: 90\n  critical: 60\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError):
        load_rules(bad_thresholds)
