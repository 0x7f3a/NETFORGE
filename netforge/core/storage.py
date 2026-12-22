"""Local project storage (SQLite) and JSON import/export.

By default the database lives at ``$XDG_DATA_HOME/netforge/netforge.db``
(usually ``~/.local/share/netforge/netforge.db``).  Set ``NETFORGE_DB`` to
override the location.
"""
from __future__ import annotations

import json
import logging
import os
import sqlite3
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator

from .models import Project, new_id, now_iso

log = logging.getLogger("netforge.storage")

_SCHEMA = """
CREATE TABLE IF NOT EXISTS projects (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    data TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS baselines (
    id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL,
    name TEXT NOT NULL,
    data TEXT NOT NULL,
    created_at TEXT NOT NULL
);
"""


class StorageError(RuntimeError):
    """Raised when a project cannot be stored, loaded or exchanged."""


def default_db_path() -> Path:
    env = os.environ.get("NETFORGE_DB")
    if env:
        return Path(env).expanduser()
    base = os.environ.get("XDG_DATA_HOME")
    root = Path(base).expanduser() if base else Path.home() / ".local" / "share"
    return root / "netforge" / "netforge.db"


@dataclass
class ProjectSummary:
    id: str
    name: str
    description: str
    created_at: str
    updated_at: str
    devices: int
    links: int


@dataclass
class BaselineSummary:
    id: str
    project_id: str
    name: str
    created_at: str


class ProjectStore:
    """SQLite-backed project store with a small settings key/value table."""

    def __init__(self, db_path: str | os.PathLike[str] | None = None):
        self.path = Path(db_path).expanduser() if db_path else default_db_path()
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            raise StorageError(f"Cannot create data directory {self.path.parent}: {exc}") from exc
        self._init()

    # -- connection helpers ------------------------------------------------

    @contextmanager
    def _db(self) -> Iterator[sqlite3.Connection]:
        try:
            conn = sqlite3.connect(str(self.path), timeout=10)
        except sqlite3.Error as exc:
            raise StorageError(f"Cannot open database {self.path}: {exc}") from exc
        conn.row_factory = sqlite3.Row
        try:
            yield conn
            conn.commit()
        except sqlite3.Error as exc:
            conn.rollback()
            raise StorageError(f"Database error: {exc}") from exc
        finally:
            conn.close()

    def _init(self) -> None:
        try:
            with self._db() as conn:
                conn.executescript(_SCHEMA)
        except StorageError:
            raise
        except sqlite3.Error as exc:  # pragma: no cover - defensive
            raise StorageError(f"Cannot initialise database: {exc}") from exc

    # -- projects ----------------------------------------------------------

    def save_project(self, project: Project) -> None:
        project.touch()
        try:
            data = json.dumps(project.to_dict(), ensure_ascii=False)
        except (TypeError, ValueError) as exc:
            raise StorageError(f"Project cannot be serialised: {exc}") from exc
        with self._db() as conn:
            conn.execute(
                """
                INSERT INTO projects (id, name, description, data, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    name = excluded.name,
                    description = excluded.description,
                    data = excluded.data,
                    updated_at = excluded.updated_at
                """,
                (
                    project.id,
                    project.name.strip() or "Untitled Network",
                    project.description,
                    data,
                    project.created_at,
                    project.updated_at,
                ),
            )
        log.info("Saved project '%s' (%s, %d devices)", project.name, project.id, len(project.devices))

    def load_project(self, project_id: str) -> Project | None:
        with self._db() as conn:
            row = conn.execute("SELECT data FROM projects WHERE id = ?", (project_id,)).fetchone()
        if row is None:
            return None
        try:
            data = json.loads(row["data"])
            project = Project.from_dict(data)
        except (ValueError, TypeError, json.JSONDecodeError) as exc:
            raise StorageError(f"Stored project '{project_id}' is damaged: {exc}") from exc
        # The database row is the source of truth for the record id.
        project.id = project_id
        return project

    def list_projects(self) -> list[ProjectSummary]:
        with self._db() as conn:
            rows = conn.execute(
                "SELECT id, name, description, data, created_at, updated_at FROM projects "
                "ORDER BY updated_at DESC, name COLLATE NOCASE"
            ).fetchall()
        out: list[ProjectSummary] = []
        for row in rows:
            devices = links = 0
            try:
                data = json.loads(row["data"])
                devices = len(data.get("devices", []))
                links = len(data.get("links", []))
            except (ValueError, TypeError, AttributeError):
                log.warning("Project record %s has unreadable data", row["id"])
            out.append(
                ProjectSummary(
                    id=row["id"],
                    name=row["name"],
                    description=row["description"] or "",
                    created_at=row["created_at"],
                    updated_at=row["updated_at"],
                    devices=devices,
                    links=links,
                )
            )
        return out

    def delete_project(self, project_id: str) -> bool:
        with self._db() as conn:
            cur = conn.execute("DELETE FROM projects WHERE id = ?", (project_id,))
            deleted = cur.rowcount > 0
            conn.execute("DELETE FROM baselines WHERE project_id = ?", (project_id,))
        if deleted:
            log.info("Deleted project %s", project_id)
        return deleted

    # -- saved baselines (named snapshots for what-if comparison) -----------

    def save_baseline(self, project_id: str, name: str, project_data: dict) -> BaselineSummary:
        """Store a named snapshot of a project as a what-if baseline."""
        clean = name.strip()
        if not project_id:
            raise StorageError("Save the project before storing a baseline.")
        if not clean:
            raise StorageError("Baseline name must not be empty.")
        if not isinstance(project_data, dict):
            raise StorageError("Baseline data must be a project snapshot.")
        try:
            data = json.dumps(project_data, ensure_ascii=False)
        except (TypeError, ValueError) as exc:
            raise StorageError(f"Baseline cannot be serialised: {exc}") from exc
        summary = BaselineSummary(id=new_id("base"), project_id=project_id, name=clean, created_at=now_iso())
        with self._db() as conn:
            conn.execute(
                "INSERT INTO baselines (id, project_id, name, data, created_at) VALUES (?, ?, ?, ?, ?)",
                (summary.id, project_id, clean, data, summary.created_at),
            )
        log.info("Saved baseline '%s' for project %s", clean, project_id)
        return summary

    def list_baselines(self, project_id: str) -> list[BaselineSummary]:
        with self._db() as conn:
            rows = conn.execute(
                "SELECT id, project_id, name, created_at FROM baselines WHERE project_id = ? "
                "ORDER BY created_at DESC, name COLLATE NOCASE",
                (project_id,),
            ).fetchall()
        return [
            BaselineSummary(
                id=str(r["id"]), project_id=str(r["project_id"]), name=str(r["name"]), created_at=str(r["created_at"])
            )
            for r in rows
        ]

    def load_baseline(self, baseline_id: str) -> tuple[BaselineSummary, dict] | None:
        with self._db() as conn:
            row = conn.execute(
                "SELECT id, project_id, name, created_at, data FROM baselines WHERE id = ?", (baseline_id,)
            ).fetchone()
        if row is None:
            return None
        try:
            data = json.loads(row["data"])
        except (ValueError, TypeError, json.JSONDecodeError) as exc:
            raise StorageError(f"Stored baseline '{baseline_id}' is damaged: {exc}") from exc
        if not isinstance(data, dict):
            raise StorageError(f"Stored baseline '{baseline_id}' is damaged: not an object")
        summary = BaselineSummary(
            id=str(row["id"]), project_id=str(row["project_id"]), name=str(row["name"]), created_at=str(row["created_at"])
        )
        return summary, data

    def delete_baseline(self, baseline_id: str) -> bool:
        with self._db() as conn:
            cur = conn.execute("DELETE FROM baselines WHERE id = ?", (baseline_id,))
            deleted = cur.rowcount > 0
        if deleted:
            log.info("Deleted baseline %s", baseline_id)
        return deleted

    def latest_project_id(self) -> str | None:
        with self._db() as conn:
            row = conn.execute("SELECT id FROM projects ORDER BY updated_at DESC LIMIT 1").fetchone()
        return str(row["id"]) if row else None

    def project_exists(self, project_id: str) -> bool:
        with self._db() as conn:
            row = conn.execute("SELECT 1 FROM projects WHERE id = ?", (project_id,)).fetchone()
        return row is not None

    # -- import / export ---------------------------------------------------

    def export_json(self, project: Project, path: str | os.PathLike[str]) -> Path:
        target = Path(path).expanduser()
        try:
            target.parent.mkdir(parents=True, exist_ok=True)
            text = json.dumps(project.to_dict(), indent=2, ensure_ascii=False)
            target.write_text(text + "\n", encoding="utf-8")
        except OSError as exc:
            raise StorageError(f"Cannot write {target}: {exc}") from exc
        log.info("Exported project '%s' to %s", project.name, target)
        return target

    def import_json(self, path: str | os.PathLike[str]) -> Project:
        source = Path(path).expanduser()
        try:
            raw = source.read_text(encoding="utf-8")
        except OSError as exc:
            raise StorageError(f"Cannot read {source}: {exc}") from exc
        try:
            data = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise StorageError(f"{source.name} is not valid JSON: {exc}") from exc
        if isinstance(data, dict) and "project" in data and isinstance(data["project"], dict) and "devices" not in data:
            data = data["project"]
        if not isinstance(data, dict) or not isinstance(data.get("devices"), list) or not isinstance(data.get("links"), list):
            raise StorageError(f"{source.name} is not a NETFORGE project file (missing device or link list).")
        try:
            project = Project.from_dict(data)
        except (ValueError, TypeError, KeyError) as exc:
            raise StorageError(f"{source.name} is not a NETFORGE project: {exc}") from exc
        log.info("Imported project '%s' from %s", project.name, source)
        return project

    # -- settings ----------------------------------------------------------

    def get_setting(self, key: str, default: str = "") -> str:
        with self._db() as conn:
            row = conn.execute("SELECT value FROM settings WHERE key = ?", (key,)).fetchone()
        return str(row["value"]) if row is not None else default

    def set_setting(self, key: str, value: str) -> None:
        with self._db() as conn:
            conn.execute(
                "INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                (key, str(value)),
            )

    def get_bool(self, key: str, default: bool) -> bool:
        raw = self.get_setting(key, "1" if default else "0")
        return raw.strip().lower() in ("1", "true", "yes", "on")

    def set_bool(self, key: str, value: bool) -> None:
        self.set_setting(key, "1" if value else "0")

    def get_int(self, key: str, default: int) -> int:
        raw = self.get_setting(key, str(default))
        try:
            return int(raw)
        except ValueError:
            return default

    def set_int(self, key: str, value: int) -> None:
        self.set_setting(key, str(int(value)))

    def info(self) -> dict:
        return {"path": str(self.path), "exists": self.path.exists(), "checked_at": now_iso()}
