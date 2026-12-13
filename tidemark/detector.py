import statistics

from tidemark.rules_loader import DEFAULT_CONFIG


def _is_sensitive_path(path: str | None, sensitive_paths: list[str]) -> bool:
    if not path:
        return False
    lowered = path.lower()
    return any(
        lowered.startswith(prefix.lower()) or prefix.lower() in lowered
        for prefix in sensitive_paths
    )


def analyze_ip_behavior(
    ip: str, events: list, config: dict | None = None
) -> dict | None:
    cfg = config or DEFAULT_CONFIG
    min_events = cfg.get("min_events_per_ip", 3)
    if len(events) < min_events:
        return None

    sensitive_paths = cfg.get("sensitive_paths", DEFAULT_CONFIG["sensitive_paths"])
    rules_cfg = cfg.get("rules", DEFAULT_CONFIG["rules"])
    sev_cfg = cfg.get("severity_thresholds", DEFAULT_CONFIG["severity_thresholds"])

    epochs = [e["epoch"] for e in events]
    failed = [e for e in events if e["action"] == "ssh_failed"]
    accepted = [e for e in events if e["action"] == "ssh_accepted"]
    unique_users = {e["username"] for e in events if e["username"]}

    sensitive_events = [
        e for e in events if _is_sensitive_path(e["path"], sensitive_paths)
    ]
    unique_sensitive_paths = sorted({e["path"] for e in sensitive_events if e["path"]})

    span_seconds = epochs[-1] - epochs[0]
    span_hours = span_seconds / 3600.0
    intervals = [epochs[i + 1] - epochs[i] for i in range(len(epochs) - 1)]
    avg_interval_min = (statistics.mean(intervals) / 60.0) if intervals else 0.0

    score = 0
    reasons = []
    has_suspicious_context = False

    # Règle 1 : Slow Recon sur chemins sensibles
    r_recon = rules_cfg.get("slow_recon", {})
    if r_recon.get("enabled", True):
        min_paths = r_recon.get("min_unique_paths", 3)
        min_hours = r_recon.get("min_span_hours", 4.0)
        if len(unique_sensitive_paths) >= min_paths and span_hours >= min_hours:
            has_suspicious_context = True
            score += int(r_recon.get("score", 40))
            reasons.append(
                f"Slow recon web : {len(unique_sensitive_paths)} chemins sensibles sondés "
                f"sur {span_hours:.1f}h ({', '.join(unique_sensitive_paths[:5])})"
            )
            statuses = set(r_recon.get("probing_statuses", [401, 403, 404]))
            probing_min = r_recon.get("probing_min_count", 3)
            probing_events = [
                e for e in sensitive_events if e["status_code"] in statuses
            ]
            if len(probing_events) >= probing_min:
                score += int(r_recon.get("probing_score", 15))
                reasons.append(
                    f"Sondage d'existence : {len(probing_events)} requêtes sensibles "
                    f"avec réponses {'/'.join(str(s) for s in sorted(statuses))}"
                )

    # Règle 2 : Persistance lente SSH
    r_persist = rules_cfg.get("ssh_slow_persistence", {})
    if r_persist.get("enabled", True):
        min_failed = r_persist.get("min_failed", 5)
        min_hours = r_persist.get("min_span_hours", 6.0)
        min_avg_min = r_persist.get("min_avg_interval_min", 15.0)
        if (
            span_hours >= min_hours
            and len(failed) >= min_failed
            and avg_interval_min >= min_avg_min
        ):
            has_suspicious_context = True
            score += int(r_persist.get("score", 35))
            reasons.append(
                f"Persistance lente : {len(failed)} échecs étalés sur {span_hours:.1f}h "
                f"(intervalle moyen : {avg_interval_min:.0f} min)"
            )

    # Règle 3 : Password spraying lent
    r_spray = rules_cfg.get("slow_password_spraying", {})
    if r_spray.get("enabled", True):
        min_users = r_spray.get("min_unique_users", 4)
        min_failed = r_spray.get("min_failed", 5)
        min_hours = r_spray.get("min_span_hours", 4.0)
        if (
            len(unique_users) >= min_users
            and len(failed) >= min_failed
            and span_hours >= min_hours
        ):
            has_suspicious_context = True
            score += int(r_spray.get("score", 20))
            reasons.append(
                f"Password spraying lent : {len(unique_users)} utilisateurs ciblés "
                f"({', '.join(sorted(list(unique_users))[:5])})"
            )

    # Règle 4 : Connexion SSH réussie après tentatives échouées
    r_breach = rules_cfg.get("ssh_success_after_failures", {})
    if r_breach.get("enabled", True) and failed and accepted:
        first_fail = min(e["epoch"] for e in failed)
        last_success = max(e["epoch"] for e in accepted)
        if last_success > first_fail:
            has_suspicious_context = True
            score += int(r_breach.get("score", 35))
            reasons.append(
                "Alerte critique : connexion SSH réussie après des tentatives échouées"
            )

    # Règle 5 : Cadence régulière (Beaconing)
    r_beacon = rules_cfg.get("regular_cadence_beaconing", {})
    if r_beacon.get("enabled", True):
        req_context = r_beacon.get("requires_suspicious_context", True)
        min_intervals = r_beacon.get("min_intervals", 4)
        min_med_sec = r_beacon.get("min_median_interval_sec", 300)
        max_mad_ratio = r_beacon.get("max_mad_ratio", 0.25)

        context_ok = (not req_context) or has_suspicious_context
        if context_ok and len(intervals) >= min_intervals:
            med_int = statistics.median(intervals)
            mad_int = statistics.median([abs(x - med_int) for x in intervals])
            if med_int >= min_med_sec and (mad_int / med_int) <= max_mad_ratio:
                score += int(r_beacon.get("score", 30))
                reasons.append(
                    f"Cadence régulière (beaconing) : intervalle médian ~{med_int/60:.0f} min "
                    f"(dispersion médiane {(mad_int/med_int)*100:.0f}%)"
                )

    if (r_beacon.get("requires_suspicious_context", True) and not has_suspicious_context) or score == 0:
        return None

    score = min(score, 100)
    crit_thresh = int(sev_cfg.get("critical", 75))
    high_thresh = int(sev_cfg.get("high", 50))
    severity = (
        "CRITICAL"
        if score >= crit_thresh
        else "HIGH"
        if score >= high_thresh
        else "MEDIUM"
    )

    return {
        "src_ip": ip,
        "score": score,
        "severity": severity,
        "total_events": len(events),
        "failed_count": len(failed),
        "accepted_count": len(accepted),
        "sensitive_paths_count": len(unique_sensitive_paths),
        "span_hours": round(span_hours, 2),
        "first_seen": events[0]["timestamp"],
        "last_seen": events[-1]["timestamp"],
        "reasons": reasons,
    }
