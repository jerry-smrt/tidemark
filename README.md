# TideMark

[![CI](https://github.com/jerry-smrt/tidemark/actions/workflows/ci.yml/badge.svg)](https://github.com/jerry-smrt/tidemark/actions/workflows/ci.yml)

**TideMark** is an open-source **Low & Slow** attack detector written in Python. Instead of focusing only on high-volume bursts over short windows, TideMark keeps persistent state in SQLite to surface slow, stealthy patterns spread across hours or days.

## Why Low & Slow?

Classic rate limiters and burst rules catch rapid brute-force attempts or aggressive directory scanners, while missing attackers who pace their actions over long periods:

* **Slow SSH persistence**: repeated authentication failures spaced far apart over many hours or days.
* **Slow password spraying**: probing multiple user accounts gradually to stay below per-account or per-minute thresholds.
* **Breach after slow probing**: failed attempts followed later by a successful authentication from the same source.
* **Web slow recon**: gradual probing of sensitive paths (`/.env`, `/.git`, `/wp-login.php`, `/phpmyadmin`, `/actuator`) over several hours, paired with correlated regular cadence (`beaconing`) without false positives on benign traffic.

## Project Structure

```text
tidemark/
├── pyproject.toml
├── README.md
├── rules/
│   └── default_rules.yaml
├── samples/
├── tests/
│   └── test_tidemark.py
└── tidemark/
    ├── __init__.py
    ├── cli.py
    ├── detector.py
    ├── parser.py
    ├── rules_loader.py
    ├── storage.py
    └── web_parser.py

