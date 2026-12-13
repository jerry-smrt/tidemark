import sqlite3
from pathlib import Path

DEFAULT_DB = Path("tidemark_state.db")


class StateDB:
    def __init__(self, db_path: Path = DEFAULT_DB):
        self.conn = sqlite3.connect(db_path)
        self.conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self):
        self.conn.execute("""
            CREATE TABLE IF NOT EXISTS events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                epoch REAL NOT NULL,
                src_ip TEXT NOT NULL,
                username TEXT,
                method TEXT NOT NULL DEFAULT '',
                path TEXT NOT NULL DEFAULT '',
                status_code INTEGER,
                user_agent TEXT NOT NULL DEFAULT '',
                action TEXT NOT NULL,
                source_file TEXT,
                UNIQUE(epoch, src_ip, username, method, path, action)
            )
        """)
        self._ensure_columns()
        self.conn.execute("CREATE INDEX IF NOT EXISTS idx_src_ip ON events(src_ip)")
        self.conn.commit()

    def _ensure_columns(self):
        existing = {
            row["name"]
            for row in self.conn.execute("PRAGMA table_info(events)").fetchall()
        }
        migrations = {
            "method": "TEXT NOT NULL DEFAULT ''",
            "path": "TEXT NOT NULL DEFAULT ''",
            "status_code": "INTEGER",
            "user_agent": "TEXT NOT NULL DEFAULT ''",
        }
        for col, col_type in migrations.items():
            if col not in existing:
                self.conn.execute(f"ALTER TABLE events ADD COLUMN {col} {col_type}")

    def insert_events(self, events: list[dict]) -> int:
        cursor = self.conn.cursor()
        inserted = 0
        for ev in events:
            try:
                cursor.execute(
                    """
                    INSERT INTO events (
                        timestamp, epoch, src_ip, username,
                        method, path, status_code, user_agent, action, source_file
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        ev["timestamp"],
                        ev["epoch"],
                        ev["src_ip"],
                        ev.get("username") or "",
                        ev.get("method") or "",
                        ev.get("path") or "",
                        ev.get("status_code"),
                        ev.get("user_agent") or "",
                        ev["action"],
                        ev["source_file"],
                    ),
                )
                inserted += 1
            except sqlite3.IntegrityError:
                pass
        self.conn.commit()
        return inserted

    def get_events_by_ip(self) -> dict[str, list[sqlite3.Row]]:
        rows = self.conn.execute(
            "SELECT * FROM events ORDER BY src_ip, epoch ASC"
        ).fetchall()
        grouped: dict[str, list[sqlite3.Row]] = {}
        for row in rows:
            grouped.setdefault(row["src_ip"], []).append(row)
        return grouped
