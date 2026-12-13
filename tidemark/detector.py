import ipaddress
import statistics

from tidemark.rules_loader import DEFAULT_CONFIG

STATIC_ASSET_EXTENSIONS = (
    ".css",
    ".js",
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".svg",
    ".ico",
    ".woff",
    ".woff2",
    ".ttf",
    ".map",
)


def _get_field(event, key: str, default=None):
    if isinstance(event, dict):
        return event.get(key, default)
    try:
        val = event[key]
        return default if val is None else val
    except (KeyError, IndexError, TypeError):
        return default


def _is_sensitive_path(path: str | None, sensitive_paths: list[str]) -> bool:
    if not path:
        return False
    lowered = path.lower()
    return any(
        lowered.startswith(prefix.lower()) or prefix.lower() in lowered
        for prefix in sensitive_paths
    )


def _is_static_asset(event) -> bool:
    path = _get_field(event, "path")
    status = _get_field(event, "status_code")
    if not path or status not in (200, 304):
        return False
    return path.lower().endswith(STATIC_ASSET_EXTENSIONS)


def _is_allowlisted_path(path: str | None, allowed_paths: list[str]) -> bool:
    if not path or not allowed_paths:
        return False
    lowered = path.lower()
    return any(lowered.startswith(p.lower()) for p in allowed_paths)


def _is_allowlisted_ua(ua: str | None, allowed_uas: list[str]) -> bool:
    if not ua or not allowed_uas:
        return False
    lowered = ua.lower()
    return any(pattern.lower() in lowered for pattern in allowed_uas)


def _ip_matches_allowlist(ip: str, allowed_ips: list[str]) -> bool:
    if not allowed_ips:
        return False
    try:
        ip_obj = ipaddress.ip_address(ip)
    except ValueError:
        return ip in allowed_ips

    for entry in allowed_ips:
        if entry == ip:
            return True
        try:
            network = ipaddress.ip_network(entry, strict=False)
            if ip_obj.version == network.version and ip_obj in network:
                return True
        except ValueError:
            continue
    return False


def analyze_ip_behavior(
    ip: str, events: list, config: dict | None = None
) -> dict | None:
    cfg = config or DEFAULT_CONFIG
    min_events = cfg.get("min_events_per_ip", 3)
    if len(events) < min_events:
        return None

    allow_cfg = cfg.get("allowlist", DEFAULT_CONFIG["allowlist"])
    allowed_ips = allow_cfg.get("ips", [])
    ip_mode = allow_cfg.get("ip_mode", "suppress")
    dampen_factor = float(allow_cfg.get("dampen_factor", 0.25))
    allowed_paths = allow_cfg.get("paths", [])
    allowed_uas = allow_cfg.get("user_agents", [])

    ip_is_allowed = _ip_matches_allowlist(ip, allowed_ips)
    if ip_is_allowed and ip_mode == "suppress":
        return None

    filtered_events = [
        e
        for e in events
        if not _is_allowlisted_path(_get_field(e, "path"), allowed_paths)
        and not _is_allowlisted_ua(_get_field(e, "user_agent"), allowed_uas)
    ]
    if len(filtered_events) < min_events:
        return None

    sensitive_paths = cfg.get("sensitive_paths", DEFAULT_CONFIG["sensitive_paths"])
    rules_cfg = cfg.get("rules", DEFAULT_CONFIG["rules"])
    sev_cfg = cfg.get("severity_thresholds", DEFAULT_CONFIG["severity_thresholds"])

    epochs = [_get_field(e, "epoch") for e in filtered_events]
    failed = [e for e in filtered_events if _get_field(e, "action") == "ssh_failed"]
    accepted = [e for e in filtered_events if _get_field(e, "action") == "ssh_accepted"]
    unique_users = {
        _get_field(e, "username") for e in filtered_events if _get_field(e, "username")
    }

    sensitive_events = [
        e
        for e in filtered_events
        if not _is_static_asset(e)
        and _is_sensitive_path(_get_field(e, "path"), sensitive_paths)
    ]
    unique_sensitive_paths = sorted(
        {_get_field(e, "path") for e in sensitive_events if _get_field(e, "path")}
    )

    span_seconds = epochs[-1] - epochs[0]
    span_hours = span_seconds / 3600.0
    intervals = [epochs[i + 1] - epochs[i] for i in range(len(epochs) - 1)]
    avg_interval_min = (statistics.mean(intervals) / 60.0) if intervals else 0.0

    score = 0
    reasons = []
    score_breakdown = []
    has_suspicious_context = False

    def _add_signal(rule_name: str, points: int, reason_text: str):
        nonlocal score
        pts = int(points)
        score += pts
        reasons.append(reason_text)
        score_breakdown.append(
            {
                "rule": rule_name,
                "label": reason_text,
                "points": pts,
            }
        )

    # Règle 1 : Slow Recon sur chemins sensibles
    r_recon = rules_cfg.get("slow_recon", {})
    if r_recon.get("enabled", True):
        min_paths = r_recon.get("min_unique_paths", 3)
        min_hours = r_recon.get("min_span_hours", 4.0)
        if len(unique_sensitive_paths) >= min_paths and span_hours >= min_hours:
            has_suspicious_context = True
            _add_signal(
                "slow_recon",
                r_recon.get("score", 40),
                f"Slow recon web : {len(unique_sensitive_paths)} chemins sensibles sondés "
                f"sur {span_hours:.1f}h ({', '.join(unique_sensitive_paths[:5])})",
            )
            statuses = set(r_recon.get("probing_statuses", [401, 403, 404]))
            probing_min = r_recon.get("probing_min_count", 3)
            probing_events = [
                e for e in sensitive_events if _get_field(e, "status_code") in statuses
            ]
            if len(probing_events) >= probing_min:
                _add_signal(
                    "slow_recon_probing",
                    r_recon.get("probing_score", 15),
                    f"Sondage d'existence : {len(probing_events)} requêtes sensibles "
                    f"avec réponses {'/'.join(str(s) for s in sorted(statuses))}",
                )

            unique_uas = {
                _get_field(e, "user_agent")
                for e in sensitive_events
                if _get_field(e, "user_agent")
            }
            ua_min = int(r_recon.get("ua_rotation_min_count", 2))
            if len(unique_uas) >= ua_min:
                _add_signal(
                    "slow_recon_ua_rotation",
                    r_recon.get("ua_rotation_score", 15),
                    f"Rotation de User-Agent sur reconnaissance : {len(unique_uas)} "
                    f"User-Agents distincts observés",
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
            _add_signal(
                "ssh_slow_persistence",
                r_persist.get("score", 35),
                f"Persistance lente : {len(failed)} échecs étalés sur {span_hours:.1f}h "
                f"(intervalle moyen : {avg_interval_min:.0f} min)",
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
            _add_signal(
                "slow_password_spraying",
                r_spray.get("score", 20),
                f"Password spraying lent : {len(unique_users)} utilisateurs ciblés "
                f"({', '.join(sorted(list(unique_users))[:5])})",
            )

    # Règle 4 : Connexion SSH réussie après tentatives échouées
    r_breach = rules_cfg.get("ssh_success_after_failures", {})
    if r_breach.get("enabled", True) and failed and accepted:
        first_fail = min(_get_field(e, "epoch") for e in failed)
        last_success = max(_get_field(e, "epoch") for e in accepted)
        if last_success > first_fail:
            has_suspicious_context = True
            _add_signal(
                "ssh_success_after_failures",
                r_breach.get("score", 35),
                "Alerte critique : connexion SSH réussie après des tentatives échouées",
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
                _add_signal(
                    "regular_cadence_beaconing",
                    r_beacon.get("score", 30),
                    f"Cadence régulière (beaconing) : intervalle médian ~{med_int/60:.0f} min "
                    f"(dispersion médiane {(mad_int/med_int)*100:.0f}%)",
                )

    if (r_beacon.get("requires_suspicious_context", True) and not has_suspicious_context) or score == 0:
        return None

    if ip_is_allowed and ip_mode == "dampen":
        dampened_score = round(score * dampen_factor)
        delta = dampened_score - score
        score = dampened_score
        reason_msg = f"Score atténué (allowlist IP, facteur {dampen_factor})"
        reasons.append(reason_msg)
        score_breakdown.append(
            {
                "rule": "allowlist_dampen",
                "label": reason_msg,
                "points": delta,
            }
        )

    if score <= 0:
        return None

    if score > 100:
        cap_delta = 100 - score
        score = 100
        score_breakdown.append(
            {
                "rule": "score_cap",
                "label": "Plafonnement du score maximum à 100",
                "points": cap_delta,
            }
        )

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
        "total_events": len(filtered_events),
        "failed_count": len(failed),
        "accepted_count": len(accepted),
        "sensitive_paths_count": len(unique_sensitive_paths),
        "span_hours": round(span_hours, 2),
        "first_seen": _get_field(filtered_events[0], "timestamp"),
        "last_seen": _get_field(filtered_events[-1], "timestamp"),
        "reasons": reasons,
        "score_breakdown": score_breakdown,
    }
