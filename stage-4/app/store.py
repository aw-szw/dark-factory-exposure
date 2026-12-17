import os
import sqlite3
from contextlib import contextmanager

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS teams (
    team_id TEXT PRIMARY KEY
);
CREATE TABLE IF NOT EXISTS token_registry (
    token TEXT PRIMARY KEY,
    caller TEXT NOT NULL,
    current INTEGER NOT NULL,
    day INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS deployments (
    deployment_id TEXT PRIMARY KEY,
    team_id TEXT NOT NULL,
    criticality INTEGER NOT NULL,
    windows TEXT NOT NULL,
    last_scan_day INTEGER
);
CREATE TABLE IF NOT EXISTS deployment_packages (
    deployment_id TEXT NOT NULL,
    ecosystem TEXT NOT NULL,
    package TEXT NOT NULL,
    version TEXT NOT NULL,
    PRIMARY KEY (deployment_id, ecosystem, package)
);
CREATE TABLE IF NOT EXISTS releases (
    ecosystem TEXT NOT NULL,
    package TEXT NOT NULL,
    version TEXT NOT NULL,
    version_key TEXT NOT NULL,
    day INTEGER NOT NULL,
    yanked_day INTEGER,
    requires TEXT NOT NULL DEFAULT '[]',
    PRIMARY KEY (ecosystem, package, version_key)
);
CREATE TABLE IF NOT EXISTS advisories (
    advisory_id TEXT PRIMARY KEY,
    ecosystem TEXT NOT NULL,
    package TEXT NOT NULL,
    ranges TEXT NOT NULL,
    severity INTEGER NOT NULL,
    likelihood INTEGER NOT NULL,
    published_day INTEGER NOT NULL,
    exploited_day INTEGER,
    amended_day INTEGER,
    withdrawn_day INTEGER
);
CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    deployment_id TEXT NOT NULL,
    day INTEGER NOT NULL,
    packages TEXT NOT NULL,
    seq INTEGER NOT NULL DEFAULT 0,
    accepted_at_high_day INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS changes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    deployment_id TEXT NOT NULL,
    day INTEGER NOT NULL,
    criticality INTEGER,
    windows TEXT,
    seq INTEGER NOT NULL DEFAULT 0,
    accepted_at_high_day INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS exposures (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    deployment_id TEXT NOT NULL,
    advisory_id TEXT NOT NULL,
    ecosystem TEXT NOT NULL,
    package TEXT NOT NULL,
    version TEXT NOT NULL,
    opened_day INTEGER NOT NULL,
    fix_by INTEGER NOT NULL,
    closed_day INTEGER
);
CREATE TABLE IF NOT EXISTS freezes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    deployment_id TEXT NOT NULL,
    from_day INTEGER NOT NULL,
    until_day INTEGER NOT NULL,
    day INTEGER NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_open_exposure
    ON exposures(deployment_id, advisory_id) WHERE closed_day IS NULL;
CREATE INDEX IF NOT EXISTS idx_exposure_deployment
    ON exposures(deployment_id, closed_day);
CREATE TABLE IF NOT EXISTS plans (
    day INTEGER PRIMARY KEY,
    slots INTEGER NOT NULL,
    upgrades TEXT NOT NULL,
    seq INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS idempotency (
    caller TEXT NOT NULL,
    key TEXT NOT NULL,
    path TEXT NOT NULL,
    body TEXT NOT NULL,
    status INTEGER NOT NULL,
    response TEXT,
    PRIMARY KEY (caller, key)
);
CREATE INDEX IF NOT EXISTS idx_advisories_package ON advisories(ecosystem, package);
CREATE TABLE IF NOT EXISTS deployment_history (
    deployment_id TEXT NOT NULL,
    effective_day INTEGER NOT NULL,
    criticality INTEGER NOT NULL,
    windows TEXT NOT NULL,
    packages TEXT NOT NULL,
    last_scan_day INTEGER,
    PRIMARY KEY (deployment_id, effective_day)
);
CREATE TABLE IF NOT EXISTS exposure_versions (
    exposure_id INTEGER NOT NULL,
    effective_day INTEGER NOT NULL,
    version TEXT NOT NULL,
    PRIMARY KEY (exposure_id, effective_day)
);
CREATE INDEX IF NOT EXISTS idx_exposure_versions_exposure
    ON exposure_versions(exposure_id, effective_day);
CREATE INDEX IF NOT EXISTS idx_freezes_deployment ON freezes(deployment_id, from_day, until_day);
CREATE TABLE IF NOT EXISTS advisory_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    advisory_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    day INTEGER NOT NULL,
    seq INTEGER NOT NULL,
    accepted_at_high_day INTEGER NOT NULL,
    ranges TEXT,
    severity INTEGER,
    exploited_day INTEGER
);
CREATE INDEX IF NOT EXISTS idx_advisory_events_adv ON advisory_events(advisory_id, day, seq);
CREATE TABLE IF NOT EXISTS acceptances (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    deployment_id TEXT NOT NULL,
    advisory_id TEXT NOT NULL,
    from_day INTEGER NOT NULL,
    until_day INTEGER NOT NULL,
    day INTEGER NOT NULL,
    seq INTEGER NOT NULL,
    accepted_at_high_day INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_acceptances_pair ON acceptances(deployment_id, advisory_id);
CREATE TABLE IF NOT EXISTS deployment_base (
    deployment_id TEXT PRIMARY KEY,
    criticality INTEGER NOT NULL,
    windows TEXT NOT NULL,
    packages TEXT NOT NULL,
    last_scan_day INTEGER
);
CREATE TABLE IF NOT EXISTS advisory_base (
    advisory_id TEXT PRIMARY KEY,
    ecosystem TEXT NOT NULL,
    package TEXT NOT NULL,
    ranges TEXT NOT NULL,
    severity INTEGER NOT NULL,
    likelihood INTEGER NOT NULL,
    published_day INTEGER NOT NULL,
    exploited_day INTEGER
);
CREATE TABLE IF NOT EXISTS base_exposures (
    deployment_id TEXT NOT NULL,
    advisory_id TEXT NOT NULL,
    ecosystem TEXT NOT NULL,
    package TEXT NOT NULL,
    version TEXT NOT NULL,
    opened_day INTEGER NOT NULL,
    PRIMARY KEY (deployment_id, advisory_id)
);
"""

DELETE_TABLES = [
    "base_exposures",
    "advisory_base",
    "deployment_base",
    "acceptances",
    "advisory_events",
    "exposure_versions",
    "deployment_history",
    "idempotency",
    "plans",
    "freezes",
    "exposures",
    "changes",
    "scans",
    "advisories",
    "releases",
    "deployment_packages",
    "deployments",
    "token_registry",
    "teams",
    "meta",
]


class Store:
    def __init__(self, data_dir):
        self.data_dir = data_dir
        os.makedirs(data_dir, exist_ok=True)
        self.db_path = os.path.join(data_dir, "state.db")
        self.conn = sqlite3.connect(
            self.db_path,
            check_same_thread=False,
            isolation_level=None,
            timeout=30.0,
        )
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.execute("PRAGMA synchronous=FULL")
        self.conn.execute("PRAGMA foreign_keys=ON")
        self.conn.executescript(SCHEMA)
        if self._get_meta("highest_day") is None:
            self.conn.execute("INSERT OR REPLACE INTO meta(key, value) VALUES ('highest_day', '0')")
        for key in (
            "min_as_of", "min_known", "min_scan_day", "base_day", "has_base",
            "base_seq", "event_seq",
        ):
            if self._get_meta(key) is None:
                self.conn.execute(
                    "INSERT OR REPLACE INTO meta(key, value) VALUES (?, '0')", (key,)
                )
        for table, columns in (
            ("advisories", (("amended_day", "INTEGER"), ("withdrawn_day", "INTEGER"))),
            ("scans", (("seq", "INTEGER NOT NULL DEFAULT 0"), ("accepted_at_high_day", "INTEGER NOT NULL DEFAULT 0"))),
            ("changes", (("seq", "INTEGER NOT NULL DEFAULT 0"), ("accepted_at_high_day", "INTEGER NOT NULL DEFAULT 0"))),
            ("plans", (("seq", "INTEGER NOT NULL DEFAULT 0"),)),
        ):
            existing = {r[1] for r in self.conn.execute("PRAGMA table_info(" + table + ")").fetchall()}
            for name, decl in columns:
                if name not in existing:
                    self.conn.execute("ALTER TABLE " + table + " ADD COLUMN " + name + " " + decl)

    def close(self):
        try:
            self.conn.close()
        except Exception:
            pass

    def _get_meta(self, key):
        row = self.conn.execute("SELECT value FROM meta WHERE key = ?", (key,)).fetchone()
        return None if row is None else row[0]

    def highest_day(self):
        val = self._get_meta("highest_day")
        return 0 if val is None else int(val)

    def set_highest_day(self, day):
        self.conn.execute(
            "INSERT OR REPLACE INTO meta(key, value) VALUES ('highest_day', ?)", (str(day),)
        )

    def min_as_of(self):
        val = self._get_meta("min_as_of")
        return 0 if val is None else int(val)

    def set_min_as_of(self, day):
        self.conn.execute(
            "INSERT OR REPLACE INTO meta(key, value) VALUES ('min_as_of', ?)", (str(day),)
        )

    def _int_meta(self, key):
        val = self._get_meta(key)
        return 0 if val is None else int(val)

    def _set_int_meta(self, key, day):
        self.conn.execute(
            "INSERT OR REPLACE INTO meta(key, value) VALUES (?, ?)", (key, str(day))
        )

    def min_known(self):
        return self._int_meta("min_known")

    def set_min_known(self, day):
        self._set_int_meta("min_known", day)

    def min_scan_day(self):
        return self._int_meta("min_scan_day")

    def set_min_scan_day(self, day):
        self._set_int_meta("min_scan_day", day)

    def base_day(self):
        return self._int_meta("base_day")

    def set_base_day(self, day):
        self._set_int_meta("base_day", day)

    def has_base(self):
        return self._int_meta("has_base") != 0

    def set_has_base(self, flag):
        self._set_int_meta("has_base", 1 if flag else 0)

    def base_seq(self):
        return self._int_meta("base_seq")

    def set_base_seq(self, seq):
        self._set_int_meta("base_seq", seq)

    def event_seq(self):
        return self._int_meta("event_seq")

    def set_event_seq(self, seq):
        self._set_int_meta("event_seq", seq)

    def next_event_seq(self):
        seq = self.event_seq() + 1
        self.set_event_seq(seq)
        return seq

    @contextmanager
    def tx(self):
        self.conn.execute("BEGIN IMMEDIATE")
        try:
            yield self.conn
        except BaseException:
            try:
                self.conn.execute("ROLLBACK")
            except Exception:
                pass
            raise
        else:
            self.conn.execute("COMMIT")

    def clear_all(self):
        for table in DELETE_TABLES:
            self.conn.execute("DELETE FROM " + table)
        try:
            self.conn.execute(
                "DELETE FROM sqlite_sequence WHERE name IN ('scans','changes','exposures','freezes','advisory_events','acceptances')"
            )
        except sqlite3.OperationalError:
            pass
