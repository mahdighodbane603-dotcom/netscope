"""Opens the SQLite file and brings its schema up to date.

Migrations are numbered SQL files. SQLite stores the number of the last one
applied in `user_version`, so no extra bookkeeping table or tool is needed.
"""

from __future__ import annotations

import re
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from threading import RLock

from netscope.files import private_file, private_folder

MIGRATIONS = Path(__file__).parent / "migrations"


class DatabaseVersionError(RuntimeError):
    """The file was written by a newer NetScope. Shown to the user."""


def load_migrations(folder: Path = MIGRATIONS) -> dict[int, str]:
    found = {}
    for path in sorted(folder.glob("*.sql")):
        match = re.fullmatch(r"(\d{4})_\w+", path.stem)
        if not match or int(match[1]) != len(found) + 1:
            raise ValueError(f"Migrations must be numbered without gaps: {path.name}")
        found[int(match[1])] = path.read_text(encoding="utf-8")
    return found


class Database:
    """One shared connection. A lock keeps threads from mixing transactions."""

    def __init__(self, path: Path, migrations: dict[int, str] | None = None) -> None:
        private_folder(path.parent)
        private_file(path)  # SQLite gives its extra files the same rights
        self._lock = RLock()
        self._db = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        self._db.row_factory = sqlite3.Row
        self._db.execute("PRAGMA journal_mode = WAL")
        # Enough for the indexes of a large session; the default of 2 MB is not.
        self._db.execute("PRAGMA cache_size = -65536")
        # Safe with WAL: a power cut can cost the last seconds, never the database.
        self._db.execute("PRAGMA synchronous = NORMAL")
        self._db.execute("PRAGMA foreign_keys = ON")
        self._db.execute("PRAGMA secure_delete = ON")  # deleted history is overwritten
        try:
            self._migrate(migrations or load_migrations())
        except BaseException:
            self._db.close()
            raise

    @property
    def version(self) -> int:
        return self._db.execute("PRAGMA user_version").fetchone()[0]

    def _migrate(self, migrations: dict[int, str]) -> None:
        latest = max(migrations)
        if self.version > latest:
            raise DatabaseVersionError(
                f"The database has version {self.version}, but this NetScope only knows version "
                f"{latest}. Update NetScope or choose another --data-dir."
            )
        for number in range(self.version + 1, latest + 1):
            try:
                # All or nothing: a failed migration leaves the old version intact.
                self._db.executescript(
                    f"BEGIN;\n{migrations[number]}\nPRAGMA user_version = {number};\nCOMMIT;"
                )
            except sqlite3.Error:
                if self._db.in_transaction:
                    self._db.execute("ROLLBACK")
                raise

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                yield self._db
            except BaseException:
                self._db.execute("ROLLBACK")
                raise
            self._db.execute("COMMIT")

    def query(self, sql: str, parameters: tuple | dict = ()) -> list[dict]:
        with self._lock:
            return [dict(row) for row in self._db.execute(sql, parameters)]

    def checkpoint(self) -> None:
        """Folds the write-ahead log into the main file and empties it."""
        with self._lock:
            self._db.execute("PRAGMA wal_checkpoint(TRUNCATE)")

    def close(self) -> None:
        with self._lock:
            self._db.close()


class ReadOnlyDatabase:
    """A second connection that SQLite itself refuses to write through.

    The AI agents get this one, so no mistake in their code can change data.
    """

    def __init__(self, path: Path) -> None:
        self._lock = RLock()
        self._db = sqlite3.connect(
            f"{path.resolve().as_uri()}?mode=ro", uri=True, check_same_thread=False
        )
        self._db.row_factory = sqlite3.Row
        self._db.execute("PRAGMA query_only = ON")

    def query(self, sql: str, parameters: tuple | dict = ()) -> list[dict]:
        with self._lock:
            return [dict(row) for row in self._db.execute(sql, parameters)]

    def close(self) -> None:
        with self._lock:
            self._db.close()
