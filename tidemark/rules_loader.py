from pathlib import Path

DEFAULT_RULES_PATH = Path("rules/default_rules.yaml")

DEFAULT_CONFIG: dict = {
    "version": 1,
    "min_events_per_ip": 3,
    "allowlist": {
        "ips": ["127.0.0.1", "::1"],
        "ip_mode": "suppress",
        "dampen_factor": 0.25,
        "paths": ["/healthz", "/favicon.ico"],
        "user_agents": [],
    },
    "sensitive_paths": [
        "/.env",
        "/.git",
        "/.htpasswd",
        "/.htaccess",
        "/wp-login.php",
        "/wp-config.php",
        "/xmlrpc.php",
        "/phpmyadmin",
        "/pma",
        "/admin",
        "/actuator",
        "/server-status",
        "/config",
        "/backup",
        "/api/v1/debug",
    ],
    "rules": {
        "slow_recon": {
            "enabled": True,
            "min_unique_paths": 3,
            "min_span_hours": 4.0,
            "score": 40,
            "probing_statuses": [401, 403, 404],
            "probing_min_count": 3,
            "probing_score": 15,
            "ua_rotation_min_count": 2,
            "ua_rotation_score": 15,
        },
        "ssh_slow_persistence": {
            "enabled": True,
            "min_failed": 5,
            "min_span_hours": 6.0,
            "min_avg_interval_min": 15.0,
            "score": 35,
        },
        "slow_password_spraying": {
            "enabled": True,
            "min_unique_users": 4,
            "min_failed": 5,
            "min_span_hours": 4.0,
            "score": 20,
        },
        "ssh_success_after_failures": {
            "enabled": True,
            "score": 35,
        },
        "regular_cadence_beaconing": {
            "enabled": True,
            "requires_suspicious_context": True,
            "min_intervals": 4,
            "min_median_interval_sec": 300,
            "max_mad_ratio": 0.25,
            "score": 30,
        },
    },
    "severity_thresholds": {
        "critical": 75,
        "high": 50,
    },
}


def _is_number(val) -> bool:
    return isinstance(val, (int, float)) and not isinstance(val, bool)


def _deep_merge(base: dict, override: dict) -> dict:
    merged = dict(base)
    for key, val in override.items():
        if isinstance(val, dict) and isinstance(merged.get(key), dict):
            merged[key] = _deep_merge(merged[key], val)
        elif val is not None:
            merged[key] = val
    return merged


def validate_config(cfg: dict) -> None:
    if not isinstance(cfg, dict):
        raise ValueError("La configuration doit être un dictionnaire.")

    min_events = cfg.get("min_events_per_ip")
    if isinstance(min_events, bool) or not isinstance(min_events, int) or min_events < 1:
        raise ValueError("min_events_per_ip doit être un entier >= 1.")

    allow = cfg.get("allowlist", {})
    if not isinstance(allow, dict):
        raise ValueError("allowlist doit être un dictionnaire.")

    ip_mode = allow.get("ip_mode", "suppress")
    if ip_mode not in ("suppress", "dampen"):
        raise ValueError("allowlist.ip_mode doit être 'suppress' ou 'dampen'.")

    dampen = allow.get("dampen_factor", 0.25)
    if not _is_number(dampen) or not (0.0 <= float(dampen) <= 1.0):
        raise ValueError("allowlist.dampen_factor doit être un nombre entre 0.0 et 1.0.")

    for list_key in ("ips", "paths", "user_agents"):
        vals = allow.get(list_key, [])
        if not isinstance(vals, list) or not all(isinstance(x, str) for x in vals):
            raise ValueError(f"allowlist.{list_key} doit être une liste de chaînes.")

    sens_paths = cfg.get("sensitive_paths", [])
    if not isinstance(sens_paths, list) or not all(isinstance(x, str) for x in sens_paths):
        raise ValueError("sensitive_paths doit être une liste de chaînes.")

    sev = cfg.get("severity_thresholds", {})
    if not isinstance(sev, dict):
        raise ValueError("severity_thresholds doit être un dictionnaire.")
    crit = sev.get("critical", 75)
    high = sev.get("high", 50)
    if not _is_number(crit) or not _is_number(high):
        raise ValueError("severity_thresholds.critical et high doivent être numériques.")
    if float(high) > float(crit):
        raise ValueError("severity_thresholds.high ne peut pas dépasser critical.")

    rules = cfg.get("rules", {})
    if not isinstance(rules, dict):
        raise ValueError("rules doit être un dictionnaire.")

    for rule_name, rule_cfg in rules.items():
        if not isinstance(rule_cfg, dict):
            raise ValueError(f"La règle '{rule_name}' doit être un dictionnaire.")
        if "enabled" in rule_cfg and not isinstance(rule_cfg["enabled"], bool):
            raise ValueError(f"rules.{rule_name}.enabled doit être un booléen.")
        for key, val in rule_cfg.items():
            if key == "enabled" or val is None:
                continue
            if key == "requires_suspicious_context" and not isinstance(val, bool):
                raise ValueError(f"rules.{rule_name}.{key} doit être un booléen.")
            elif key == "probing_statuses":
                if not isinstance(val, list) or not all(
                    isinstance(code, int) and not isinstance(code, bool) for code in val
                ):
                    raise ValueError(f"rules.{rule_name}.probing_statuses doit être une liste d'entiers.")
            elif key.endswith("_score") or key == "score":
                if not _is_number(val) or float(val) < 0:
                    raise ValueError(f"rules.{rule_name}.{key} doit être un nombre >= 0.")
            elif key.startswith("min_") or key.startswith("max_"):
                if not _is_number(val) or float(val) < 0:
                    raise ValueError(f"rules.{rule_name}.{key} doit être un nombre >= 0.")


def load_rules(rules_path: Path | None = None) -> dict:
    target = rules_path or DEFAULT_RULES_PATH
    merged = _deep_merge(DEFAULT_CONFIG, {})

    if target.exists():
        try:
            import yaml  # type: ignore

            loaded = yaml.safe_load(target.read_text(encoding="utf-8"))
            if loaded is not None and not isinstance(loaded, dict):
                raise ValueError("Le fichier de règles YAML doit contenir un mapping à la racine.")
            if isinstance(loaded, dict):
                merged = _deep_merge(merged, loaded)
        except ImportError:
            pass

    validate_config(merged)
    return merged
