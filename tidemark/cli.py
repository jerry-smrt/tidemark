import argparse
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

from tidemark.detector import analyze_ip_behavior
from tidemark.parser import parse_auth_log
from tidemark.reporter import render_markdown_report, write_markdown_report
from tidemark.rules_loader import load_rules
from tidemark.storage import DEFAULT_DB, StateDB
from tidemark.web_parser import parse_web_log


def generate_sample_log(path: Path):
    base = datetime(2026, 12, 10, 2, 0, 0, tzinfo=timezone.utc)
    lines = []
    users = ["root", "admin", "ubuntu", "postgres", "oracle", "git", "deploy"]
    for i in range(12):
        ts = (base + timedelta(hours=i * 3, minutes=(i % 3) * 2)).strftime("%b %d %H:%M:%S")
        user = users[i % len(users)]
        lines.append(
            f"{ts} prod-bastion sshd[{2100+i}]: Failed password for invalid user {user} "
            f"from 185.220.101.44 port {41000+i} ssh2"
        )
    ts_ok = (base + timedelta(hours=37)).strftime("%b %d %H:%M:%S")
    lines.append(
        f"{ts_ok} prod-bastion sshd[2199]: Accepted publickey for deploy "
        f"from 185.220.101.44 port 41999 ssh2"
    )
    for i in range(4):
        ts = (base + timedelta(minutes=i * 2)).strftime("%b %d %H:%M:%S")
        lines.append(
            f"{ts} prod-bastion sshd[{2300+i}]: Failed password for admin "
            f"from 198.51.100.12 port {52000+i} ssh2"
        )

    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"[+] Fichier de démonstration SSH généré : {path}")


def generate_web_sample_log(path: Path):
    base = datetime(2026, 12, 10, 1, 0, 0, tzinfo=timezone.utc)
    lines = []
    probes = [
        ("/.env", 404),
        ("/.git/config", 403),
        ("/wp-admin/setup-config.php", 404),
        ("/actuator/env", 401),
        ("/backup.zip", 404),
        ("/phpmyadmin/", 403),
    ]
    for i, (uri, status) in enumerate(probes):
        ts = (base + timedelta(hours=i * 4)).strftime("%d/%b/%Y:%H:%M:%S +0000")
        lines.append(
            f'203.0.113.88 - - [{ts}] "GET {uri} HTTP/1.1" {status} 512 "-" "Mozilla/5.0"'
        )
    for i in range(5):
        ts = (base + timedelta(hours=i * 3)).strftime("%d/%b/%Y:%H:%M:%S +0000")
        lines.append(
            f'198.51.100.77 - - [{ts}] "GET /health HTTP/1.1" 200 15 "-" "UptimeRobot/2.0"'
        )

    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"[+] Fichier de démonstration Web généré : {path}")


def _matches_filters(finding: dict, args) -> bool:
    if args.ip and finding.get("src_ip") != args.ip:
        return False
    if args.min_score is not None and finding.get("score", 0) < args.min_score:
        return False
    if args.severity and str(finding.get("severity", "")).upper() != args.severity.upper():
        return False
    return True


def main():
    parser = argparse.ArgumentParser(
        prog="tidemark",
        description="TideMark — Détecteur open source d'attaques Low & Slow",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_sample = sub.add_parser("init-sample", help="Génère un fichier de logs SSH de démonstration")
    p_sample.add_argument("--out", type=Path, default=Path("samples/ssh_low_slow.log"))

    p_wsample = sub.add_parser("init-web-sample", help="Génère un fichier de logs Web (slow recon)")
    p_wsample.add_argument("--out", type=Path, default=Path("samples/web_slow_recon.log"))

    p_analyze = sub.add_parser("analyze", help="Ingère un fichier de log et détecte les signaux Low & Slow")
    p_analyze.add_argument("logfile", type=Path, help="Chemin du fichier de log")
    p_analyze.add_argument("--format", choices=["auth", "web"], default="auth", help="Format du log (auth ou web)")
    p_analyze.add_argument("--db", type=Path, default=DEFAULT_DB, help="Base SQLite d'état persistant")
    p_analyze.add_argument("--rules", type=Path, default=Path("rules/default_rules.yaml"), help="Fichier YAML de règles")
    p_analyze.add_argument("--year", type=int, default=2026, help="Année de référence pour logs syslog SSH")
    p_analyze.add_argument("--min-score", type=int, default=None, help="Score minimal requis pour afficher une alerte")
    p_analyze.add_argument(
        "--severity",
        choices=["MEDIUM", "HIGH", "CRITICAL", "medium", "high", "critical"],
        default=None,
        help="Filtrer par niveau de sévérité",
    )
    p_analyze.add_argument("--ip", type=str, default=None, help="Filtrer sur une adresse IP source exacte")
    p_analyze.add_argument(
        "--report",
        choices=["text", "markdown", "json"],
        default="text",
        help="Format de sortie du rapport (text, markdown ou json)",
    )
    p_analyze.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Chemin du fichier dans lequel écrire le rapport généré",
    )
    p_analyze.add_argument("--json", action="store_true", help="Alias de --report json")

    args = parser.parse_args()

    if args.command == "init-sample":
        generate_sample_log(args.out)
        return

    if args.command == "init-web-sample":
        generate_web_sample_log(args.out)
        return

    if args.command == "analyze":
        rules = load_rules(args.rules)
        db = StateDB(args.db)
        events = (
            parse_auth_log(args.logfile, year=args.year)
            if args.format == "auth"
            else parse_web_log(args.logfile)
        )
        new_count = db.insert_events(events)

        findings = []
        for ip, ip_events in db.get_events_by_ip().items():
            if args.ip and ip != args.ip:
                continue
            res = analyze_ip_behavior(ip, ip_events, config=rules)
            if res and _matches_filters(res, args):
                findings.append(res)

        findings.sort(key=lambda x: x["score"], reverse=True)
        report_mode = "json" if args.json else args.report

        if report_mode == "json":
            rendered = json.dumps(findings, indent=2, ensure_ascii=False) + "\n"
        elif report_mode == "markdown":
            rendered = render_markdown_report(
                findings=findings,
                source_file=str(args.logfile),
                log_format=args.format,
                new_events=new_count,
            )
        else:
            lines = [f"\n=== TideMark v0.2 ({args.format}) | {new_count} nouveaux événements ingérés ===\n"]
            if not findings:
                lines.append("Aucune activité Low & Slow suspecte détectée.")
            else:
                for f in findings:
                    lines.append(f"[{f['severity']}] IP: {f['src_ip']} — Score: {f['score']}/100")
                    lines.append(f"  Fenêtre : {f['first_seen']} -> {f['last_seen']} ({f['span_hours']}h)")
                    breakdown = f.get("score_breakdown") or []
                    if breakdown:
                        lines.append("  Détail du score :")
                        for item in breakdown:
                            pts = item.get("points", 0)
                            sign = "+" if pts >= 0 else ""
                            lines.append(f"    • [{sign}{pts} pts] {item.get('label', item.get('rule', ''))}")
                    else:
                        for r in f["reasons"]:
                            lines.append(f"  • {r}")
                    lines.append("")
            rendered = "\n".join(lines) + "\n"

        if args.output:
            write_markdown_report(rendered, args.output)
            print(f"[+] Rapport enregistré dans : {args.output}")
        else:
            print(rendered, end="")


if __name__ == "__main__":
    main()
