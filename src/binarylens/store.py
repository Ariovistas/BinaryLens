"""Case store: SQLite database plus content-addressed, read-only blobs (plan C001, C013, C018).

Intake hashes and copies bytes but never parses them; the original file is only ever opened for
reading. Terminal analyses are immutable and re-analysing creates a new analysis row. Reviews are
kept per artifact and finding key, so they survive re-analysis. The audit log is hash-chained so
accidental edits are detectable (this is not tamper-proofing against someone who controls the
machine). Backups are single zip files with a manifest of SHA-256 digests; restore refuses to
overwrite a workspace that already holds data.
"""

from __future__ import annotations

import datetime as _dt
import hashlib
import json
import os
import shutil
import sqlite3
import stat
import tempfile
import zipfile
from pathlib import Path

from .errors import InvalidArgument, LimitExceeded, NotFound, StorageError
from .evidence import canonical_json

SCHEMA_V1 = """
CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS cases(
  id INTEGER PRIMARY KEY, label TEXT NOT NULL, created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS blobs(
  sha256 TEXT PRIMARY KEY, size_bytes INTEGER NOT NULL, relative_key TEXT NOT NULL, created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS artifacts(
  id INTEGER PRIMARY KEY, case_id INTEGER NOT NULL REFERENCES cases(id),
  blob_sha256 TEXT NOT NULL REFERENCES blobs(sha256), display_name TEXT NOT NULL, imported_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS analyses(
  id INTEGER PRIMARY KEY, artifact_id INTEGER NOT NULL REFERENCES artifacts(id),
  profile_digest TEXT NOT NULL, status TEXT NOT NULL, started_at TEXT NOT NULL, completed_at TEXT,
  result_digest TEXT, result_json TEXT, error_code TEXT);
CREATE TABLE IF NOT EXISTS observations(
  analysis_id INTEGER NOT NULL REFERENCES analyses(id), obs_id TEXT NOT NULL, kind TEXT NOT NULL,
  state TEXT NOT NULL, value_json TEXT NOT NULL, PRIMARY KEY(analysis_id, obs_id));
CREATE TABLE IF NOT EXISTS audit(
  id INTEGER PRIMARY KEY, case_id INTEGER, event TEXT NOT NULL, entity_id TEXT, at TEXT NOT NULL, detail_json TEXT);
CREATE INDEX IF NOT EXISTS ix_artifacts_case ON artifacts(case_id);
CREATE INDEX IF NOT EXISTS ix_analyses_artifact ON analyses(artifact_id);
"""

MIGRATION_V2 = """
ALTER TABLE artifacts ADD COLUMN origin TEXT NOT NULL DEFAULT 'own';
ALTER TABLE analyses ADD COLUMN job_id INTEGER;
ALTER TABLE audit ADD COLUMN prev_hash TEXT;
ALTER TABLE audit ADD COLUMN hash TEXT;
CREATE TABLE IF NOT EXISTS jobs(
  id INTEGER PRIMARY KEY, artifact_id INTEGER NOT NULL REFERENCES artifacts(id), status TEXT NOT NULL,
  attempts INTEGER NOT NULL DEFAULT 0, last_error TEXT, analysis_id INTEGER, created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS reviews(
  id INTEGER PRIMARY KEY, artifact_id INTEGER NOT NULL REFERENCES artifacts(id), finding_key TEXT NOT NULL,
  state TEXT NOT NULL, reason TEXT, value_digest TEXT NOT NULL, analysis_id INTEGER, updated_at TEXT NOT NULL,
  UNIQUE(artifact_id, finding_key));
CREATE TABLE IF NOT EXISTS review_history(
  id INTEGER PRIMARY KEY, review_id INTEGER NOT NULL REFERENCES reviews(id), state TEXT NOT NULL,
  reason TEXT, at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS snapshots(
  id INTEGER PRIMARY KEY, digest TEXT NOT NULL UNIQUE, meta_json TEXT NOT NULL, records_json TEXT NOT NULL,
  rejected_json TEXT NOT NULL, imported_at TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS ix_jobs_artifact ON jobs(artifact_id);
CREATE INDEX IF NOT EXISTS ix_reviews_artifact ON reviews(artifact_id);
"""

SCHEMA_VERSION = 2
REVIEW_STATES = ("UNREVIEWED", "ACKNOWLEDGED", "DISMISSED", "NEEDS_REVIEW")
ORIGINS = ("own", "unknown")
JOB_STATES = ("QUEUED", "RUNNING", "DONE", "FAILED", "INTERRUPTED", "REFUSED")


def now() -> str:
    return _dt.datetime.now(_dt.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def default_home() -> Path:
    return Path(os.environ.get("BINARYLENS_HOME", ".binarylens"))


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while chunk := fh.read(1 << 20):
            h.update(chunk)
    return h.hexdigest()


class Store:
    def __init__(self, home: str | Path | None = None, *, reconcile: bool = True) -> None:
        self.home = Path(home) if home else default_home()
        self.blob_dir = self.home / "blobs"
        self.db_path = self.home / "binarylens.db"
        try:
            self.blob_dir.mkdir(parents=True, exist_ok=True)
            self.db = sqlite3.connect(self.db_path, check_same_thread=False)
        except (OSError, sqlite3.Error) as e:
            raise StorageError(f"cannot open workspace at {self.home}: {e}") from e
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA foreign_keys = ON")
        self.db.execute("PRAGMA busy_timeout = 5000")
        try:
            self.db.execute("PRAGMA journal_mode = WAL")
        except sqlite3.Error:
            pass
        self.migrated_from: int | None = None
        self._migrate()
        if reconcile:
            self._reconcile()

    def close(self) -> None:
        self.db.close()

    # -- schema and migrations ----------------------------------------------------------
    def schema_version(self) -> int:
        row = self.db.execute("SELECT value FROM meta WHERE key='schema_version'").fetchone()
        return int(row["value"]) if row else 0

    def _migrate(self) -> None:
        with self.db:
            self.db.executescript(SCHEMA_V1)
            self.db.execute("INSERT OR IGNORE INTO meta VALUES('schema_version', '1')")
        ver = self.schema_version()
        if ver > SCHEMA_VERSION:
            raise StorageError(
                f"workspace schema {ver} is newer than this tool supports ({SCHEMA_VERSION})",
                "upgrade BinaryLens; the workspace was not changed",
            )
        if ver == 1:
            has_rows = self.db.execute("SELECT COUNT(*) FROM cases").fetchone()[0]
            if has_rows:  # keep a copy of the pre-migration database next to it
                backup = self.home / f"binarylens.db.pre-v2-{_dt.datetime.now().strftime('%Y%m%d%H%M%S')}.bak"
                dst = sqlite3.connect(backup)
                with dst:
                    self.db.backup(dst)
                dst.close()
            try:
                with self.db:
                    for stmt in [s.strip() for s in MIGRATION_V2.split(";") if s.strip()]:
                        self.db.execute(stmt)
                    self.db.execute("UPDATE meta SET value='2' WHERE key='schema_version'")
            except sqlite3.Error as e:
                raise StorageError(f"schema migration 1 -> 2 failed and was rolled back: {e}") from e
            self.migrated_from = 1
            self._rechain_audit()
            if has_rows:
                with self.db:
                    self._audit("workspace.migrated", "1->2", None, {"from": 1, "to": 2})

    def _reconcile(self) -> None:
        """After a crash, mark work left RUNNING as INTERRUPTED (never silently deleted)."""
        with self.db:
            n = self.db.execute(
                "UPDATE analyses SET status='INTERRUPTED', completed_at=? WHERE status='RUNNING'", (now(),)
            ).rowcount
            self.db.execute("UPDATE jobs SET status='INTERRUPTED', updated_at=? WHERE status='RUNNING'", (now(),))
            if n:
                self._audit("analysis.interrupted", str(n), None, {"count": n})

    # -- audit (hash chained) ---------------------------------------------------------
    @staticmethod
    def _audit_hash(prev: str, case_id, event: str, entity: str, at: str, detail_json: str) -> str:
        body = canonical_json([prev, case_id, event, entity, at, detail_json])
        return hashlib.sha256(body.encode()).hexdigest()

    def _audit(self, event: str, entity: str, case_id: int | None = None, detail: dict | None = None) -> None:
        last = self.db.execute("SELECT hash FROM audit ORDER BY id DESC LIMIT 1").fetchone()
        prev = (last["hash"] if last and last["hash"] else "") or "0" * 64
        at, dj = now(), json.dumps(detail or {}, sort_keys=True)
        h = self._audit_hash(prev, case_id, event, entity, at, dj)
        self.db.execute(
            "INSERT INTO audit(case_id, event, entity_id, at, detail_json, prev_hash, hash) VALUES(?,?,?,?,?,?,?)",
            (case_id, event, entity, at, dj, prev, h),
        )

    def _rechain_audit(self) -> None:
        prev = "0" * 64
        with self.db:
            for r in self.db.execute("SELECT * FROM audit ORDER BY id").fetchall():
                dj = r["detail_json"] or "{}"
                h = self._audit_hash(prev, r["case_id"], r["event"], r["entity_id"], r["at"], dj)
                self.db.execute("UPDATE audit SET prev_hash=?, hash=?, detail_json=? WHERE id=?", (prev, h, dj, r["id"]))
                prev = h

    def verify_audit(self) -> dict:
        prev = "0" * 64
        rows = self.db.execute("SELECT * FROM audit ORDER BY id").fetchall()
        for r in rows:
            h = self._audit_hash(prev, r["case_id"], r["event"], r["entity_id"], r["at"], r["detail_json"])
            if r["prev_hash"] != prev or r["hash"] != h:
                return {"ok": False, "entries": len(rows), "first_bad_id": r["id"]}
            prev = h
        return {"ok": True, "entries": len(rows), "head": prev}

    def audit_log(self, case_id: int | None = None, limit: int = 200) -> list[sqlite3.Row]:
        if case_id is None:
            return self.db.execute("SELECT * FROM audit ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        return self.db.execute("SELECT * FROM audit WHERE case_id=? ORDER BY id DESC LIMIT ?", (case_id, limit)).fetchall()

    # -- cases ----------------------------------------------------------------
    def create_case(self, label: str) -> int:
        label = label.strip()
        if not label or len(label) > 120:
            raise InvalidArgument("case name must be 1-120 characters")
        if any(not c.isprintable() for c in label):
            raise InvalidArgument("case name contains control characters")
        with self.db:
            cur = self.db.execute("INSERT INTO cases(label, created_at) VALUES(?,?)", (label, now()))
            self._audit("case.created", str(cur.lastrowid), cur.lastrowid, {"label": label})
        return int(cur.lastrowid)

    def case(self, case_id: int) -> sqlite3.Row:
        row = self.db.execute("SELECT * FROM cases WHERE id=?", (case_id,)).fetchone()
        if row is None:
            raise NotFound(f"case {case_id} does not exist", "list cases with: binarylens case list")
        return row

    def cases(self) -> list[sqlite3.Row]:
        return self.db.execute(
            "SELECT c.*, (SELECT COUNT(*) FROM artifacts a WHERE a.case_id=c.id) AS artifacts FROM cases c ORDER BY id"
        ).fetchall()

    def find_or_create_case(self, label: str) -> int:
        row = self.db.execute("SELECT id FROM cases WHERE label=? ORDER BY id LIMIT 1", (label,)).fetchone()
        return int(row["id"]) if row else self.create_case(label)

    def delete_case(self, case_id: int) -> dict:
        """Delete a case, its analyses and reviews. Blobs no other case uses are removed too."""
        self.case(case_id)
        arts = [r["id"] for r in self.db.execute("SELECT id FROM artifacts WHERE case_id=?", (case_id,))]
        shas = {r["blob_sha256"] for r in self.db.execute("SELECT blob_sha256 FROM artifacts WHERE case_id=?", (case_id,))}
        q = ",".join("?" * len(arts)) or "NULL"
        removed: list[tuple[str, str | None]] = []
        with self.db:
            an = [r["id"] for r in self.db.execute(f"SELECT id FROM analyses WHERE artifact_id IN ({q})", arts)]
            qa = ",".join("?" * len(an)) or "NULL"
            self.db.execute(f"DELETE FROM observations WHERE analysis_id IN ({qa})", an)
            self.db.execute(
                f"DELETE FROM review_history WHERE review_id IN (SELECT id FROM reviews WHERE artifact_id IN ({q}))", arts
            )
            self.db.execute(f"DELETE FROM reviews WHERE artifact_id IN ({q})", arts)
            self.db.execute(f"DELETE FROM jobs WHERE artifact_id IN ({q})", arts)
            self.db.execute(f"DELETE FROM analyses WHERE artifact_id IN ({q})", arts)
            self.db.execute("DELETE FROM artifacts WHERE case_id=?", (case_id,))
            self.db.execute("DELETE FROM cases WHERE id=?", (case_id,))
            for sha in sorted(shas):
                still = self.db.execute("SELECT COUNT(*) FROM artifacts WHERE blob_sha256=?", (sha,)).fetchone()[0]
                if not still:
                    key = self.db.execute("SELECT relative_key FROM blobs WHERE sha256=?", (sha,)).fetchone()
                    self.db.execute("DELETE FROM blobs WHERE sha256=?", (sha,))
                    removed.append((sha, key["relative_key"] if key else None))
            self._audit(
                "case.deleted",
                str(case_id),
                case_id,
                {"artifacts": len(arts), "analyses": len(an), "blobs_removed": len(removed)},
            )
        for _sha, key in removed:
            if key:
                p = self.blob_dir / key
                try:
                    os.chmod(p, stat.S_IRUSR | stat.S_IWUSR)
                    p.unlink()
                except OSError:
                    pass
        return {
            "artifacts": len(arts),
            "analyses": len(an),
            "blobs_removed": len(removed),
            "blobs_kept": len(shas) - len(removed),
        }

    # -- intake ---------------------------------------------------------------
    def import_bytes(self, case_id: int, name: str, data: bytes, max_bytes: int, origin: str = "own") -> int:
        if len(data) > max_bytes:
            raise LimitExceeded(f"file is larger than the {max_bytes}-byte limit")
        tmpdir = tempfile.mkdtemp(prefix=".bl-upload-", dir=self.home)
        try:
            p = Path(tmpdir) / "upload.bin"
            p.write_bytes(data)
            return self.import_file(case_id, p, max_bytes, origin=origin, display_name=name)
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)

    def import_file(
        self, case_id: int, path: str | Path, max_bytes: int, origin: str = "own", display_name: str | None = None
    ) -> int:
        self.case(case_id)
        if origin not in ORIGINS:
            raise InvalidArgument(f"origin must be one of {', '.join(ORIGINS)}")
        p = Path(path)
        if p.is_symlink():
            raise InvalidArgument(f"{p.name} is a symbolic link; import the file it points to instead")
        if not p.is_file():
            raise InvalidArgument(f"not a regular file: {p.name}")
        h = hashlib.sha256()
        size = 0
        fd, tmp_name = tempfile.mkstemp(prefix=".staging-", dir=self.blob_dir)
        tmp = Path(tmp_name)
        try:
            with open(p, "rb") as src, os.fdopen(fd, "wb") as dst:
                while chunk := src.read(1 << 20):
                    size += len(chunk)
                    if size > max_bytes:
                        raise LimitExceeded(f"file is larger than the {max_bytes}-byte limit")
                    h.update(chunk)
                    dst.write(chunk)
            sha = h.hexdigest()
            key = f"{sha[:2]}/{sha}"
            final = self.blob_dir / key
            if not final.exists():
                final.parent.mkdir(exist_ok=True)
                os.replace(tmp, final)
                os.chmod(final, stat.S_IRUSR | stat.S_IRGRP)
        except OSError as e:
            raise StorageError(f"could not copy {p.name} into the store: {e.strerror}") from e
        finally:
            if tmp.exists():
                tmp.unlink()
        name = display_name or p.name
        name = "".join(c if c.isprintable() else "?" for c in name.replace("\\", "/").rsplit("/", 1)[-1])[:255]
        name = name or "unnamed"
        with self.db:
            self.db.execute("INSERT OR IGNORE INTO blobs VALUES(?,?,?,?)", (sha, size, key, now()))
            cur = self.db.execute(
                "INSERT INTO artifacts(case_id, blob_sha256, display_name, imported_at, origin) VALUES(?,?,?,?,?)",
                (case_id, sha, name, now(), origin),
            )
            self._audit("artifact.imported", str(cur.lastrowid), case_id, {"sha256": sha, "size": size, "origin": origin})
        return int(cur.lastrowid)

    def artifact(self, artifact_id: int) -> sqlite3.Row:
        row = self.db.execute(
            "SELECT a.*, b.size_bytes, b.relative_key FROM artifacts a JOIN blobs b ON b.sha256=a.blob_sha256 WHERE a.id=?",
            (artifact_id,),
        ).fetchone()
        if row is None:
            raise NotFound(f"artifact {artifact_id} does not exist")
        return row

    def artifacts(self, case_id: int | None = None) -> list[sqlite3.Row]:
        q = (
            "SELECT a.*, b.size_bytes, (SELECT MAX(id) FROM analyses n WHERE n.artifact_id=a.id "
            "AND n.result_json IS NOT NULL) AS last_analysis, "
            "(SELECT status FROM analyses n WHERE n.artifact_id=a.id ORDER BY id DESC LIMIT 1) AS last_status "
            "FROM artifacts a JOIN blobs b ON b.sha256=a.blob_sha256"
        )
        if case_id is None:
            return self.db.execute(q + " ORDER BY a.id").fetchall()
        return self.db.execute(q + " WHERE a.case_id=? ORDER BY a.id", (case_id,)).fetchall()

    def blob_path(self, artifact_id: int) -> Path:
        art = self.artifact(artifact_id)
        path = self.blob_dir / art["relative_key"]
        try:
            actual = _sha256_file(path)
        except OSError as e:
            raise StorageError(f"stored blob for artifact {artifact_id} cannot be read: {e.strerror}") from e
        if actual != art["blob_sha256"]:
            raise StorageError("stored blob no longer matches its SHA-256; refusing to analyse")
        return path

    def read_blob(self, artifact_id: int, offset: int, length: int) -> bytes:
        path = self.blob_path(artifact_id)
        with open(path, "rb") as fh:
            fh.seek(offset)
            return fh.read(length)

    # -- jobs -----------------------------------------------------------------
    def create_job(self, artifact_id: int) -> int:
        self.artifact(artifact_id)
        with self.db:
            cur = self.db.execute(
                "INSERT INTO jobs(artifact_id, status, created_at, updated_at) VALUES(?,?,?,?)",
                (artifact_id, "QUEUED", now(), now()),
            )
        return int(cur.lastrowid)

    def update_job(
        self, job_id: int, status: str, *, error: str | None = None, analysis_id: int | None = None, attempt: bool = False
    ) -> None:
        assert status in JOB_STATES
        with self.db:
            self.db.execute(
                "UPDATE jobs SET status=?, last_error=COALESCE(?, last_error), analysis_id=COALESCE(?, analysis_id), "
                "attempts=attempts+?, updated_at=? WHERE id=?",
                (status, error, analysis_id, 1 if attempt else 0, now(), job_id),
            )

    def job(self, job_id: int) -> sqlite3.Row:
        row = self.db.execute(
            "SELECT j.*, a.display_name FROM jobs j JOIN artifacts a ON a.id=j.artifact_id WHERE j.id=?", (job_id,)
        ).fetchone()
        if row is None:
            raise NotFound(f"job {job_id} does not exist")
        return row

    def jobs(self, status: str | None = None, limit: int = 100) -> list[sqlite3.Row]:
        q = "SELECT j.*, a.display_name FROM jobs j JOIN artifacts a ON a.id=j.artifact_id"
        if status:
            return self.db.execute(q + " WHERE j.status=? ORDER BY j.id DESC LIMIT ?", (status, limit)).fetchall()
        return self.db.execute(q + " ORDER BY j.id DESC LIMIT ?", (limit,)).fetchall()

    # -- analyses -------------------------------------------------------------
    def start_analysis(self, artifact_id: int, profile_digest: str, job_id: int | None = None) -> int:
        with self.db:
            cur = self.db.execute(
                "INSERT INTO analyses(artifact_id, profile_digest, status, started_at, job_id) VALUES(?,?,?,?,?)",
                (artifact_id, profile_digest, "RUNNING", now(), job_id),
            )
        return int(cur.lastrowid)

    def finish_analysis(self, analysis_id: int, result: dict, result_digest: str) -> str:
        statuses = {s["status"] for s in result["stages"]}
        status = "COMPLETE"
        if result["summary"]["format"] not in ("PE", "ELF"):
            status = "UNSUPPORTED"
        elif statuses & {"FAILED", "PARTIAL"}:
            status = "PARTIAL"
        with self.db:  # result and observations commit atomically
            self.db.execute(
                "UPDATE analyses SET status=?, completed_at=?, result_digest=?, result_json=? WHERE id=?",
                (status, now(), result_digest, json.dumps(result, separators=(",", ":")), analysis_id),
            )
            self.db.executemany(
                "INSERT INTO observations VALUES(?,?,?,?,?)",
                [(analysis_id, o["id"], o["kind"], o["state"], json.dumps(o["value"])) for o in result["observations"]],
            )
            case_id = self.db.execute(
                "SELECT a.case_id FROM analyses n JOIN artifacts a ON a.id=n.artifact_id WHERE n.id=?", (analysis_id,)
            ).fetchone()[0]
            self._audit("analysis.completed", str(analysis_id), case_id, {"status": status, "result_digest": result_digest})
        return status

    def fail_analysis(self, analysis_id: int, code: str) -> None:
        with self.db:
            self.db.execute(
                "UPDATE analyses SET status='FAILED', completed_at=?, error_code=? WHERE id=?", (now(), code, analysis_id)
            )
            self._audit("analysis.failed", str(analysis_id), None, {"code": code})

    def analyses(self, artifact_id: int | None = None, case_id: int | None = None) -> list[sqlite3.Row]:
        q = (
            "SELECT n.id, n.artifact_id, n.status, n.started_at, n.completed_at, n.result_digest, n.error_code, "
            "a.display_name, a.case_id FROM analyses n JOIN artifacts a ON a.id=n.artifact_id"
        )
        if artifact_id is not None:
            return self.db.execute(q + " WHERE n.artifact_id=? ORDER BY n.id DESC", (artifact_id,)).fetchall()
        if case_id is not None:
            return self.db.execute(q + " WHERE a.case_id=? ORDER BY n.id DESC", (case_id,)).fetchall()
        return self.db.execute(q + " ORDER BY n.id DESC").fetchall()

    def analysis(self, analysis_id: int) -> dict:
        row = self.db.execute(
            "SELECT n.*, a.display_name, a.blob_sha256, a.case_id, a.origin FROM analyses n "
            "JOIN artifacts a ON a.id=n.artifact_id WHERE n.id=?",
            (analysis_id,),
        ).fetchone()
        if row is None:
            raise NotFound(f"analysis {analysis_id} does not exist")
        if not row["result_json"]:
            raise NotFound(f"analysis {analysis_id} has no result (status {row['status']})")
        return {
            "id": row["id"],
            "artifact_id": row["artifact_id"],
            "case_id": row["case_id"],
            "name": row["display_name"],
            "status": row["status"],
            "result_digest": row["result_digest"],
            "completed_at": row["completed_at"],
            "origin": row["origin"],
            "result": json.loads(row["result_json"]),
        }

    # -- reviews (C013) ---------------------------------------------------------
    def set_review(
        self,
        artifact_id: int,
        finding_key: str,
        state: str,
        value_digest: str,
        reason: str | None = None,
        analysis_id: int | None = None,
    ) -> int:
        if state not in REVIEW_STATES:
            raise InvalidArgument(f"review state must be one of {', '.join(REVIEW_STATES)}")
        reason = (reason or "").strip()[:500] or None
        if state == "DISMISSED" and not reason:
            raise InvalidArgument("a reason is required to dismiss a finding")
        if reason and any(ord(c) < 32 and c not in "\n\t" for c in reason):
            raise InvalidArgument("review reason contains control characters")
        if not finding_key or len(finding_key) > 300:
            raise InvalidArgument("finding key must be 1-300 characters")
        art = self.artifact(artifact_id)
        with self.db:
            self.db.execute(
                "INSERT INTO reviews(artifact_id, finding_key, state, reason, value_digest, analysis_id, updated_at) "
                "VALUES(?,?,?,?,?,?,?) ON CONFLICT(artifact_id, finding_key) DO UPDATE SET state=excluded.state, "
                "reason=excluded.reason, value_digest=excluded.value_digest, analysis_id=excluded.analysis_id, "
                "updated_at=excluded.updated_at",
                (artifact_id, finding_key, state, reason, value_digest, analysis_id, now()),
            )
            rid = self.db.execute(
                "SELECT id FROM reviews WHERE artifact_id=? AND finding_key=?", (artifact_id, finding_key)
            ).fetchone()[0]
            self.db.execute(
                "INSERT INTO review_history(review_id, state, reason, at) VALUES(?,?,?,?)", (rid, state, reason, now())
            )
            self._audit("review.set", finding_key[:80], art["case_id"], {"artifact": artifact_id, "state": state})
        return int(rid)

    def reviews(self, artifact_id: int) -> dict[str, dict]:
        out = {}
        for r in self.db.execute("SELECT * FROM reviews WHERE artifact_id=?", (artifact_id,)).fetchall():
            hist = [
                dict(h)
                for h in self.db.execute("SELECT state, reason, at FROM review_history WHERE review_id=? ORDER BY id", (r["id"],))
            ]
            out[r["finding_key"]] = {**dict(r), "history": hist}
        return out

    # -- advisory snapshots (C012) -------------------------------------------------
    def add_snapshot(self, snap: dict) -> tuple[int, bool]:
        row = self.db.execute("SELECT id FROM snapshots WHERE digest=?", (snap["digest"],)).fetchone()
        if row:
            return int(row["id"]), False
        with self.db:
            cur = self.db.execute(
                "INSERT INTO snapshots(digest, meta_json, records_json, rejected_json, imported_at) VALUES(?,?,?,?,?)",
                (snap["digest"], json.dumps(snap["meta"]), json.dumps(snap["records"]), json.dumps(snap["rejected"]), now()),
            )
            self._audit(
                "advisories.imported",
                snap["digest"][:16],
                None,
                {"records": len(snap["records"]), "rejected": len(snap["rejected"])},
            )
        return int(cur.lastrowid), True

    def snapshot(self, snapshot_id: int | None = None) -> dict | None:
        if snapshot_id is None:
            row = self.db.execute("SELECT * FROM snapshots ORDER BY id DESC LIMIT 1").fetchone()
        else:
            row = self.db.execute("SELECT * FROM snapshots WHERE id=?", (snapshot_id,)).fetchone()
        if row is None:
            if snapshot_id is not None:
                raise NotFound(f"advisory snapshot {snapshot_id} does not exist")
            return None
        return {
            "id": row["id"],
            "digest": row["digest"],
            "meta": json.loads(row["meta_json"]),
            "records": json.loads(row["records_json"]),
            "rejected": json.loads(row["rejected_json"]),
            "imported_at": row["imported_at"],
        }

    def snapshots(self) -> list[dict]:
        out = []
        for r in self.db.execute(
            "SELECT id, digest, meta_json, records_json, rejected_json, imported_at FROM snapshots ORDER BY id DESC"
        ).fetchall():
            out.append(
                {
                    "id": r["id"],
                    "digest": r["digest"],
                    "meta": json.loads(r["meta_json"]),
                    "records": len(json.loads(r["records_json"])),
                    "rejected": len(json.loads(r["rejected_json"])),
                    "imported_at": r["imported_at"],
                }
            )
        return out

    # -- health ---------------------------------------------------------------
    def doctor(self) -> dict:
        integrity = self.db.execute("PRAGMA integrity_check").fetchone()[0]
        missing, mismatched = [], []
        for r in self.db.execute("SELECT sha256, relative_key FROM blobs").fetchall():
            p = self.blob_dir / r["relative_key"]
            if not p.exists():
                missing.append(r["sha256"][:16])
            elif _sha256_file(p) != r["sha256"]:
                mismatched.append(r["sha256"][:16])
        counts = {
            t: self.db.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0]
            for t in ("cases", "artifacts", "analyses", "observations", "reviews", "jobs", "snapshots", "audit")
        }
        audit = self.verify_audit()
        return {
            "schema_version": self.schema_version(),
            "sqlite_integrity": integrity,
            "blobs_missing": missing,
            "blobs_mismatched": mismatched,
            "audit": audit,
            "counts": counts,
            "ok": integrity == "ok" and not missing and not mismatched and audit["ok"],
        }

    # -- backup ----------------------------------------------------------------
    def backup(self, dest: str | Path) -> dict:
        from . import __version__

        dest = Path(dest)
        if dest.exists():
            raise InvalidArgument(f"{dest.name} already exists; choose a new backup file name")
        dest.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix="bl-backup-") as td:
            snap = Path(td) / "binarylens.db"
            dst = sqlite3.connect(snap)
            with dst:
                self.db.backup(dst)
            dst.close()
            files = {"binarylens.db": snap}
            for r in self.db.execute("SELECT relative_key FROM blobs ORDER BY relative_key").fetchall():
                files[f"blobs/{r['relative_key']}"] = self.blob_dir / r["relative_key"]
            manifest = {
                "format": "binarylens-backup",
                "format_version": 1,
                "tool_version": __version__,
                "schema_version": self.schema_version(),
                "created_at": now(),
                "files": {name: {"sha256": _sha256_file(p), "size": p.stat().st_size} for name, p in files.items()},
            }
            tmp = dest.with_name(dest.name + ".partial")
            with zipfile.ZipFile(tmp, "w", zipfile.ZIP_DEFLATED) as z:
                z.writestr("manifest.json", json.dumps(manifest, indent=2, sort_keys=True))
                for name, p in files.items():
                    z.write(p, name)
            os.replace(tmp, dest)
        with self.db:
            self._audit("workspace.backup", dest.name, None, {"files": len(files)})
        return {"path": str(dest), "files": len(files), "schema_version": manifest["schema_version"]}


def verify_backup(path: str | Path) -> dict:
    path = Path(path)
    problems: list[str] = []
    try:
        with zipfile.ZipFile(path) as z:
            names = set(z.namelist())
            if "manifest.json" not in names:
                return {"ok": False, "problems": ["manifest.json is missing"]}
            manifest = json.loads(z.read("manifest.json"))
            if not isinstance(manifest, dict) or manifest.get("format") != "binarylens-backup":
                return {"ok": False, "problems": ["not a BinaryLens backup"]}
            listed = manifest.get("files", {})
            for name in sorted(names - set(listed) - {"manifest.json"}):
                problems.append(f"unlisted file in backup: {name[:80]}")
            for name, info in listed.items():
                if name.startswith("/") or ".." in Path(name).parts or "\\" in name:
                    problems.append(f"unsafe path in manifest: {name[:80]}")
                    continue
                if name not in names:
                    problems.append(f"missing from backup: {name[:80]}")
                    continue
                h = hashlib.sha256()
                with z.open(name) as fh:
                    while chunk := fh.read(1 << 20):
                        h.update(chunk)
                if h.hexdigest() != info.get("sha256"):
                    problems.append(f"digest mismatch: {name[:80]}")
    except (OSError, zipfile.BadZipFile, json.JSONDecodeError, AttributeError) as e:
        return {"ok": False, "problems": [f"cannot read backup: {type(e).__name__}"]}
    return {
        "ok": not problems,
        "problems": problems,
        "schema_version": manifest.get("schema_version"),
        "tool_version": manifest.get("tool_version"),
        "files": len(listed),
        "created_at": manifest.get("created_at"),
    }


def restore_backup(path: str | Path, home: str | Path) -> dict:
    """Restore into a new or empty workspace folder. Never overwrites an existing workspace."""
    home = Path(home)
    if home.exists() and any(home.iterdir()):
        raise InvalidArgument(f"{home} is not empty; restore into a new, empty folder")
    check = verify_backup(path)
    if not check["ok"]:
        raise StorageError("backup failed verification: " + "; ".join(check["problems"][:3]))
    if (check.get("schema_version") or 0) > SCHEMA_VERSION:
        raise StorageError("backup comes from a newer BinaryLens; upgrade first")
    home.parent.mkdir(parents=True, exist_ok=True)
    staging = Path(tempfile.mkdtemp(prefix=".bl-restore-", dir=home.parent))
    try:
        with zipfile.ZipFile(path) as z:
            manifest = json.loads(z.read("manifest.json"))
            for name in manifest["files"]:
                target = staging / name
                target.parent.mkdir(parents=True, exist_ok=True)
                with z.open(name) as src, open(target, "wb") as dst:
                    shutil.copyfileobj(src, dst)
                if name.startswith("blobs/"):
                    os.chmod(target, stat.S_IRUSR | stat.S_IRGRP)
        if home.exists():
            home.rmdir()
        os.replace(staging, home)
    finally:
        if staging.exists():
            shutil.rmtree(staging, ignore_errors=True)
    s = Store(home)
    doc = s.doctor()
    with s.db:
        s._audit("workspace.restored", Path(path).name, None, {"files": check["files"]})
    s.close()
    return {"home": str(home), "files": check["files"], "doctor_ok": doc["ok"]}
