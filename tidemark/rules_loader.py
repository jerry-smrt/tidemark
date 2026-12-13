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


def _deep_merge(base: dict, override: dict) -> dict:
    merged = dict(base)
    for key, val in override.items():
        if isinstance(val, dict) and isinstance(merged.get(key), dict):
            merged[key] = _deep_merge(merged[key], val)
        elif val is not None:
            merged[key] = val
    return merged


def load_rules(rules_path: Path | None = None) -> dict:
    target = rules_path or DEFAULT_RULES_PATH
    if not target.exists():
        return _deep_merge(DEFAULT_CONFIG, {})

    try:
        import yaml  # type: ignore

        loaded = yaml.safe_load(target.read_text(encoding="utf-8"))
        if isinstance(loaded, dict):
            return _deep_merge(DEFAULT_CONFIG, loaded)
    except ImportError:
        pass

    return _deep_merge(DEFAULT_CONFIG, {})
