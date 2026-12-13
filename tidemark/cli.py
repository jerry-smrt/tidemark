import argparse
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

from tidemark.detector import analyze_ip_behavior
from tidemark.parser import parse_auth_log
from tidemark.rules_loader import DEFAULT_RULES_PATH, load_rules
from tidemark.storage import StateDB
from tidemark.web_parser import parse_web_log


def generate_sample_log(output_path: Path):
    base = datetime(2026, 12, 10, 2, 0, 0, tzinfo=timezone.utc)
    lines = []

    for day in range(3):
        ts = (base + timedelta(days=day, hours=8)).strftime("%b %d %H:%M:%S")
        lines.append(f"{ts} prod-srv sshd[1024]: Accepted publickey for deploy from 10.10.1.5 port 50122 ssh2")

    users = ["admin", "ubuntu", "oracle", "postgres", "test", "git", "root"]
    for i in range(12):
        ts = (base + timedelta(hours=i * 3, minutes=(i % 3) * 2)).strftime("%b %d %H:%M:%S")
        user = users[i % len(users)]
        lines.append(f"{ts} prod-srv sshd[{2000+i}]: Failed password for invalid user {user} from 185.220.101.44 port {41000+i} ssh2")

    ts_win = (base + timedelta(hours=37)).strftime("%b %d %H:%M:%S")
    lines.append(f"{ts_win} prod-srv sshd[2099]: Accepted password for git from 185.220.101.44 port 41099 ssh2")

    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"[+] Fichier de démonstration SSH généré : {output_path}")


def generate_web_sample_log(output_path: Path):
    base = datetime(2026, 12, 10, 1, 0, 0, tzinfo=timezone.utc)
    lines = []

    for i in range(5):
        ts = (base + timedelta(hours=i * 2)).strftime("%d/%b/%Y:%H:%M:%S %z")
        lines.append(f'198.51.100.20 - - [{ts}] "GET /index.html HTTP/1.1" 200 1024 "-" "Mozilla/5.0"')

    paths = ["/.env", "/.git/config", "/wp-login.php", "/phpmyadmin/", "/actuator/env", "/backup.zip"]
    for idx, path in enumerate(paths):
        ts = (base + timedelta(hours=idx * 4)).strftime("%d/%b/%Y:%H:%M:%S %z")
        lines.append(f'203.0.113.88 - - [{ts}] "GET {path} HTTP/1.1" 404 196 "-" "curl/8.5.0"')

    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"[+] Fichier de démonstration Web généré : {output_path}")


def _detect_format(log_path: Path, fmt: str) -> str:
    if fmt != "auto":
        return fmt
    sample = log_path.read_text(encoding="utf-8", errors="replace")[:2048]
    if '"GET ' in sample or '"POST ' in sample or '"HEAD ' in sample:
        return "web"
    return "auth"


def main():
    parser = argparse.ArgumentParser(
        prog="tidemark",
        description="TideMark — Détecteur open source d'attaques Low & Slow",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_demo = sub.add_parser("init-sample", help="Génère un fichier de logs SSH de démonstration")
    p_demo.add_argument("-o", "--output", default="samples/ssh_low_slow.log")

    p_web_demo = sub.add_parser("init-web-sample", help="Génère un fichier de logs Web (slow recon)")
    p_web_demo.add_argument("-o", "--output", default="samples/web_slow_recon.log")

    p_analyze = sub.add_parser("analyze", help="Ingère un fichier de log et détecte les signaux Low & Slow")
    p_analyze.add_argument("logfile", help="Chemin vers le fichier de log")
    p_analyze.add_argument("--format", choices=["auto", "auth", "web"], default="auto", help="Format du log")
    p_analyze.add_argument("--rules", default=str(DEFAULT_RULES_PATH), help="Fichier YAML de règles")
    p_analyze.add_argument("--db", default="tidemark_state.db", help="Base SQLite d'état")
    p_analyze.add_argument("--json", action="store_true", help="Affiche le rapport en JSON")

    args = parser.parse_args()

    if args.command == "init-sample":
        generate_sample_log(Path(args.output))
        return

    if args.command == "init-web-sample":
        generate_web_sample_log(Path(args.output))
        return

    if args.command == "analyze":
        log_path = Path(args.logfile)
        if not log_path.exists():
            print(f"[!] Fichier introuvable : {log_path}")
            return

        rules_cfg = load_rules(Path(args.rules))
        fmt = _detect_format(log_path, args.format)
        events = parse_web_log(log_path) if fmt == "web" else parse_auth_log(log_path)

        db = StateDB(Path(args.db))
        inserted = db.insert_events(events)

        findings = []
        for ip, ip_events in db.get_events_by_ip().items():
            res = analyze_ip_behavior(ip, ip_events, config=rules_cfg)
            if res:
                findings.append(res)

        findings.sort(key=lambda x: x["score"], reverse=True)

        if args.json:
            print(json.dumps(findings, indent=2, ensure_ascii=False))
            return

        print(f"\n=== TideMark v0.1 ({fmt}) | {inserted} nouveaux événements ingérés ===")
        if not findings:
            print("Aucun comportement Low & Slow détecté pour le moment.\n")
            return

        for f in findings:
            print(f"\n[{f['severity']}] IP: {f['src_ip']} — Score: {f['score']}/100")
            print(f"  Fenêtre : {f['first_seen']} -> {f['last_seen']} ({f['span_hours']}h)")
            for reason in f["reasons"]:
                print(f"  • {reason}")
        print()


if __name__ == "__main__":
    main()
