from datetime import datetime, timezone
from pathlib import Path


def render_markdown_report(
    findings: list[dict],
    source_file: str,
    log_format: str,
    new_events: int,
) -> str:
    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    lines = [
        "# TideMark — Rapport d'incident Low & Slow",
        "",
        f"- **Généré le :** `{generated_at}`",
        f"- **Source analysée :** `{source_file}` (`{log_format}`)",
        f"- **Nouveaux événements ingérés :** `{new_events}`",
        f"- **IP suspectes détectées :** `{len(findings)}`",
        "",
    ]

    if not findings:
        lines.extend([
            "## Synthèse",
            "",
            "Aucune activité Low & Slow dépassant les seuils configurés n'a été détectée.",
        ])
        return "\n".join(lines) + "\n"

    lines.extend([
        "## Tableau récapitulatif",
        "",
        "| IP Source | Sévérité | Score | Fenêtre (h) | Événements | Première activité (UTC) | Dernière activité (UTC) |",
        "| :--- | :--- | :---: | :---: | :---: | :--- | :--- |",
    ])

    for item in findings:
        lines.append(
            f"| `{item['src_ip']}` | **{item['severity']}** | {item['score']}/100 | "
            f"{item['span_hours']}h | {item['total_events']} | "
            f"`{item['first_seen']}` | `{item['last_seen']}` |"
        )

    lines.extend(["", "## Détail des indicateurs comportementaux", ""])

    for item in findings:
        lines.append(f"### `{item['src_ip']}` — {item['severity']} ({item['score']}/100)")
        lines.append("")
        breakdown = item.get("score_breakdown") or []
        if breakdown:
            for entry in breakdown:
                pts = entry.get("points", 0)
                sign = "+" if pts >= 0 else ""
                label = entry.get("label", entry.get("rule", ""))
                lines.append(f"- **`{sign}{pts} pts`** — {label}")
        else:
            for reason in item.get("reasons") or []:
                lines.append(f"- {reason}")
        lines.append("")

    return "\n".join(lines).rstrip() + "\n"


def write_markdown_report(content: str, output_path: Path) -> Path:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(content, encoding="utf-8")
    return output_path
