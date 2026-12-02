"""
SQLite-backed metadata store and audit log.

Stores file manifests, shared-space credentials, ownership info,
and a full audit trail of every verification event.
"""

import os
import json
import sqlite3
from datetime import datetime, timezone
from typing import Optional


class MetadataStore:
    """
    Persistent metadata and audit store backed by SQLite.

    Tables:
        files      – File manifests, CIDs, and ownership.
        shared_spaces – Shared-space metadata and hashed access tokens.
        audit_log  – Timestamped records of uploads, retrievals,
                     verifications, and errors.
    """

    def __init__(self, db_path: str = "dcas_metadata.db"):
        self.db_path = db_path
        self.conn = sqlite3.connect(db_path, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA journal_mode=WAL;")
        self.conn.execute("PRAGMA synchronous=NORMAL;")
        self.conn.execute("PRAGMA busy_timeout=5000;")
        self._create_tables()

    def _create_tables(self):
        """Initialize the database schema."""
        cursor = self.conn.cursor()

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS files (
                id              INTEGER PRIMARY KEY AUTOINCREMENT,
                cid             TEXT UNIQUE NOT NULL,
                filename        TEXT NOT NULL,
                hash_digest     TEXT NOT NULL,
                algorithm       TEXT NOT NULL DEFAULT 'sha256',
                total_size      INTEGER NOT NULL,
                chunk_count     INTEGER NOT NULL,
                merkle_root     TEXT NOT NULL,
                manifest_json   TEXT NOT NULL,
                owner           TEXT DEFAULT 'system',
                tags            TEXT DEFAULT '[]',
                space_id        TEXT,
                source_fingerprint TEXT,
                created_at      TEXT NOT NULL,
                updated_at      TEXT NOT NULL
            )
        """)

        file_columns = {row["name"] for row in cursor.execute("PRAGMA table_info(files)")}
        if "space_id" not in file_columns:
            cursor.execute("ALTER TABLE files ADD COLUMN space_id TEXT")
        if "source_fingerprint" not in file_columns:
            cursor.execute("ALTER TABLE files ADD COLUMN source_fingerprint TEXT")

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS shared_spaces (
                space_id            TEXT PRIMARY KEY,
                name                TEXT NOT NULL,
                admin_token_hash    TEXT NOT NULL,
                share_token_hash    TEXT,
                allow_upload        INTEGER NOT NULL DEFAULT 0,
                created_at          TEXT NOT NULL
            )
        """)
        space_columns = {row["name"] for row in cursor.execute("PRAGMA table_info(shared_spaces)")}
        if "allow_upload" not in space_columns:
            cursor.execute(
                "ALTER TABLE shared_spaces ADD COLUMN allow_upload INTEGER NOT NULL DEFAULT 0"
            )

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS public_folders (
                folder_id    TEXT PRIMARY KEY,
                name         TEXT NOT NULL,
                description  TEXT NOT NULL DEFAULT '',
                owner        TEXT,
                created_at   TEXT NOT NULL
            )
        """)
        folder_columns = {row["name"] for row in cursor.execute("PRAGMA table_info(public_folders)")}
        if "owner" not in folder_columns:
            cursor.execute("ALTER TABLE public_folders ADD COLUMN owner TEXT")
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS public_folder_files (
                folder_id   TEXT NOT NULL,
                cid         TEXT NOT NULL,
                created_at  TEXT NOT NULL,
                PRIMARY KEY (folder_id, cid)
            )
        """)
        cursor.execute("""
            CREATE INDEX IF NOT EXISTS idx_public_folder_files_cid
            ON public_folder_files(cid)
        """)

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS audit_log (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp   TEXT NOT NULL,
                event_type  TEXT NOT NULL,
                cid         TEXT,
                filename    TEXT,
                details     TEXT,
                status      TEXT NOT NULL DEFAULT 'success',
                node_id     TEXT
            )
        """)

        cursor.execute("""
            CREATE INDEX IF NOT EXISTS idx_files_cid ON files(cid)
        """)
        cursor.execute("""
            CREATE INDEX IF NOT EXISTS idx_files_space ON files(space_id)
        """)
        cursor.execute("""
            CREATE INDEX IF NOT EXISTS idx_files_source_fingerprint
            ON files(source_fingerprint)
        """)
        cursor.execute("""
            CREATE INDEX IF NOT EXISTS idx_files_hash_algorithm
            ON files(hash_digest, algorithm)
        """)
        cursor.execute("""
            CREATE INDEX IF NOT EXISTS idx_audit_cid ON audit_log(cid)
        """)
        cursor.execute("""
            CREATE INDEX IF NOT EXISTS idx_audit_event ON audit_log(event_type)
        """)

        self.conn.commit()

    # ── File manifest operations ────────────────────────────────────

    def store_manifest(
        self,
        manifest: dict,
        owner: str = "system",
        tags: list[str] | None = None,
        space_id: str | None = None,
    ) -> int:
        """
        Store a file manifest in the database.

        Args:
            manifest: The manifest dict from StorageNetwork.store_file().
            owner:    Owner identifier.
            tags:     Optional list of string tags.

        Returns:
            The database row ID.
        """
        now = datetime.now(timezone.utc).isoformat()
        cid_info = manifest["cid"]
        cid_str = cid_info["cid"]

        cursor = self.conn.cursor()
        cursor.execute(
            """
            INSERT OR REPLACE INTO files
                (cid, filename, hash_digest, algorithm, total_size,
                 chunk_count, merkle_root, manifest_json, owner, tags, space_id,
                 source_fingerprint, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                cid_str,
                manifest["filename"],
                cid_info["hash_digest"],
                cid_info["algorithm"],
                manifest["total_size"],
                manifest["chunk_count"],
                manifest["merkle_root"],
                json.dumps(manifest),
                owner,
                json.dumps(tags or []),
                space_id,
                manifest.get("source_fingerprint"),
                now,
                now,
            ),
        )
        self.conn.commit()

        if space_id is None:
            self.log_event("UPLOAD", cid_str, manifest["filename"], "File stored successfully")
        else:
            self.log_event(
                "UPLOAD",
                details="Encrypted file stored in shared space",
            )
        return cursor.lastrowid

    def get_manifest(self, cid: str) -> Optional[dict]:
        """Retrieve a manifest by CID."""
        cursor = self.conn.cursor()
        cursor.execute("SELECT manifest_json FROM files WHERE cid = ?", (cid,))
        row = cursor.fetchone()
        if row:
            return json.loads(row["manifest_json"])
        return None

    def update_manifest(self, manifest: dict, owner: str | None = None) -> bool:
        """Update a manifest and, when supplied, its public owner."""
        cid = manifest["cid"]["cid"]
        cursor = self.conn.execute(
            """
            UPDATE files SET manifest_json = ?, owner = COALESCE(?, owner),
                updated_at = ?
            WHERE cid = ?
            """,
            (
                json.dumps(manifest),
                owner,
                datetime.now(timezone.utc).isoformat(),
                cid,
            ),
        )
        self.conn.commit()
        return cursor.rowcount > 0

    def update_shared_manifest(self, cid: str, manifest: dict) -> bool:
        """Update a shared manifest without changing its public CID."""
        cid_info = manifest["cid"]
        cursor = self.conn.execute(
            """
            UPDATE files SET filename = ?, hash_digest = ?, algorithm = ?,
                total_size = ?, chunk_count = ?, merkle_root = ?,
                manifest_json = ?, source_fingerprint = ?, updated_at = ?
            WHERE cid = ? AND space_id IS NOT NULL
            """,
            (
                manifest["filename"],
                cid_info["hash_digest"],
                cid_info["algorithm"],
                manifest["total_size"],
                manifest["chunk_count"],
                manifest["merkle_root"],
                json.dumps(manifest),
                manifest.get("source_fingerprint"),
                datetime.now(timezone.utc).isoformat(),
                cid,
            ),
        )
        self.conn.commit()
        if cursor.rowcount == 0:
            return False
        self.log_event(
            "STORAGE_ENCRYPTION_MIGRATION",
            details="Encrypted shared-space file migrated",
        )
        return True

    def get_file_info(self, cid: str) -> Optional[dict]:
        """Retrieve full file metadata by CID."""
        cursor = self.conn.cursor()
        cursor.execute("SELECT * FROM files WHERE cid = ?", (cid,))
        row = cursor.fetchone()
        if row:
            return dict(row)
        return None

    def list_files(
        self,
        owner: str | None = None,
        space_id: str | None = None,
        include_private: bool = False,
    ) -> list[dict]:
        """List files, excluding shared-space files unless a space is selected."""
        cursor = self.conn.cursor()
        conditions = []
        params = []
        if space_id is not None:
            conditions.append("space_id = ?")
            params.append(space_id)
        elif not include_private:
            conditions.append("space_id IS NULL")
        if owner:
            conditions.append("owner = ?")
            params.append(owner)
        where_clause = f" WHERE {' AND '.join(conditions)}" if conditions else ""
        cursor.execute(
            "SELECT id, cid, filename, total_size, chunk_count, owner, created_at "
            f"FROM files{where_clause} ORDER BY created_at DESC",
            params,
        )
        return [dict(row) for row in cursor.fetchall()]

    def has_shared_source_fingerprint(self, fingerprint: str) -> bool:
        """Check whether matching content is already stored in a shared space."""
        row = self.conn.execute(
            """
            SELECT 1 FROM files
            WHERE space_id IS NOT NULL AND source_fingerprint = ?
            LIMIT 1
            """,
            (fingerprint,),
        ).fetchone()
        return row is not None

    def find_files_by_hash(self, hash_digest: str, algorithm: str) -> list[dict]:
        """Find public file records with an exact hash and algorithm match."""
        rows = self.conn.execute(
            """
            SELECT cid, filename, hash_digest, algorithm, total_size
            FROM files
            WHERE hash_digest = ? AND algorithm = ? AND space_id IS NULL
            ORDER BY created_at DESC
            """,
            (hash_digest, algorithm),
        ).fetchall()
        return [dict(row) for row in rows]

    def create_shared_space(
        self,
        space_id: str,
        name: str,
        admin_token_hash: str,
        share_token_hash: str,
        allow_upload: bool = False,
    ) -> None:
        now = datetime.now(timezone.utc).isoformat()
        self.conn.execute(
            """
            INSERT INTO shared_spaces
                (space_id, name, admin_token_hash, share_token_hash, allow_upload, created_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (space_id, name, admin_token_hash, share_token_hash, int(allow_upload), now),
        )
        self.conn.commit()

    def get_shared_space(self, space_id: str) -> Optional[dict]:
        row = self.conn.execute(
            "SELECT * FROM shared_spaces WHERE space_id = ?",
            (space_id,),
        ).fetchone()
        return dict(row) if row else None

    def update_shared_space_link(self, space_id: str, share_token_hash: str | None) -> bool:
        cursor = self.conn.execute(
            "UPDATE shared_spaces SET share_token_hash = ? WHERE space_id = ?",
            (share_token_hash, space_id),
        )
        self.conn.commit()
        return cursor.rowcount > 0

    def delete_shared_space(self, space_id: str) -> bool:
        cursor = self.conn.execute(
            "DELETE FROM shared_spaces WHERE space_id = ?",
            (space_id,),
        )
        self.conn.commit()
        return cursor.rowcount > 0

    def create_public_folder(
        self,
        folder_id: str,
        name: str,
        description: str,
        owner: str | None = None,
    ) -> None:
        self.conn.execute(
            """
            INSERT INTO public_folders (folder_id, name, description, owner, created_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (folder_id, name, description, owner, datetime.now(timezone.utc).isoformat()),
        )
        self.conn.commit()

    def get_public_folder(self, folder_id: str) -> Optional[dict]:
        row = self.conn.execute(
            """
            SELECT folder_id, name, description, owner, created_at
            FROM public_folders WHERE folder_id = ?
            """,
            (folder_id,),
        ).fetchone()
        return dict(row) if row else None

    def list_public_folders(self) -> list[dict]:
        rows = self.conn.execute(
            """
            SELECT folder_id, name, description, owner, created_at
            FROM public_folders ORDER BY created_at DESC
            """
        ).fetchall()
        return [dict(row) for row in rows]

    def list_public_folder_files(self, folder_id: str) -> list[dict]:
        rows = self.conn.execute(
            """
            SELECT files.id, files.cid, files.filename, files.total_size,
                   files.chunk_count, files.owner, files.created_at
            FROM public_folder_files
            JOIN files ON files.cid = public_folder_files.cid
            WHERE public_folder_files.folder_id = ? AND files.space_id IS NULL
            ORDER BY files.created_at DESC
            """,
            (folder_id,),
        ).fetchall()
        return [dict(row) for row in rows]

    def add_file_to_public_folder(self, folder_id: str, cid: str) -> bool:
        cursor = self.conn.execute(
            """
            INSERT OR IGNORE INTO public_folder_files (folder_id, cid, created_at)
            SELECT ?, ?, ?
            WHERE EXISTS (
                SELECT 1 FROM public_folders WHERE folder_id = ?
            ) AND EXISTS (
                SELECT 1 FROM files WHERE cid = ? AND space_id IS NULL
            )
            """,
            (
                folder_id,
                cid,
                datetime.now(timezone.utc).isoformat(),
                folder_id,
                cid,
            ),
        )
        self.conn.commit()
        return cursor.rowcount > 0

    def remove_file_from_public_folder(self, folder_id: str, cid: str) -> bool:
        cursor = self.conn.execute(
            "DELETE FROM public_folder_files WHERE folder_id = ? AND cid = ?",
            (folder_id, cid),
        )
        self.conn.commit()
        return cursor.rowcount > 0

    def delete_public_folder(self, folder_id: str) -> bool:
        self.conn.execute(
            "DELETE FROM public_folder_files WHERE folder_id = ?",
            (folder_id,),
        )
        cursor = self.conn.execute(
            "DELETE FROM public_folders WHERE folder_id = ?",
            (folder_id,),
        )
        self.conn.commit()
        return cursor.rowcount > 0

    def get_private_cids(self) -> set[str]:
        rows = self.conn.execute(
            "SELECT cid FROM files WHERE space_id IS NOT NULL"
        ).fetchall()
        return {row["cid"] for row in rows}

    def delete_file(self, cid: str) -> bool:
        """Delete a file's metadata by CID."""
        file_info = self.get_file_info(cid)
        is_private = bool(file_info and file_info.get("space_id"))
        self.conn.execute(
            "DELETE FROM public_folder_files WHERE cid = ?",
            (cid,),
        )
        if is_private:
            self.conn.execute(
                """
                UPDATE audit_log
                SET cid = NULL, filename = NULL, details = ?
                WHERE cid = ?
                """,
                ("Private shared-space activity", cid),
            )
            self.conn.commit()

        cursor = self.conn.cursor()
        cursor.execute("DELETE FROM files WHERE cid = ?", (cid,))
        self.conn.commit()
        if cursor.rowcount > 0:
            if is_private:
                self.log_event(
                    "DELETE",
                    details="Encrypted file deleted from shared space",
                )
            else:
                self.log_event("DELETE", cid, details="File metadata deleted")
            return True
        return False

    def search_files(self, query: str) -> list[dict]:
        """Search files by filename or CID (partial match)."""
        cursor = self.conn.cursor()
        cursor.execute(
            "SELECT id, cid, filename, total_size, owner, created_at FROM files "
            "WHERE space_id IS NULL AND (filename LIKE ? OR cid LIKE ?)",
            (f"%{query}%", f"%{query}%"),
        )
        return [dict(row) for row in cursor.fetchall()]

    # ── Audit log operations ────────────────────────────────────────

    def log_event(
        self,
        event_type: str,
        cid: str | None = None,
        filename: str | None = None,
        details: str | None = None,
        status: str = "success",
        node_id: str | None = None,
    ) -> int:
        """
        Record an event in the audit log.

        Args:
            event_type: E.g. UPLOAD, RETRIEVE, VERIFY, ERROR, DELETE.
            cid:        Related content identifier.
            filename:   Related filename.
            details:    Human-readable description.
            status:     'success', 'failure', or 'warning'.
            node_id:    Related node, if applicable.

        Returns:
            The audit log row ID.
        """
        now = datetime.now(timezone.utc).isoformat()
        cursor = self.conn.cursor()
        cursor.execute(
            """
            INSERT INTO audit_log (timestamp, event_type, cid, filename, details, status, node_id)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (now, event_type, cid, filename, details, status, node_id),
        )
        self.conn.commit()
        return cursor.lastrowid

    def get_audit_log(
        self,
        cid: str | None = None,
        event_type: str | None = None,
        limit: int = 50,
    ) -> list[dict]:
        """
        Query the audit log with optional filters.

        Args:
            cid:        Filter by content identifier.
            event_type: Filter by event type.
            limit:      Maximum number of records to return.

        Returns:
            List of audit log entries (newest first).
        """
        cursor = self.conn.cursor()
        query = "SELECT * FROM audit_log WHERE 1=1"
        params = []
        if cid:
            query += " AND cid = ?"
            params.append(cid)
        if event_type:
            query += " AND event_type = ?"
            params.append(event_type)
        query += " ORDER BY timestamp DESC LIMIT ?"
        params.append(limit)

        cursor.execute(query, params)
        return [dict(row) for row in cursor.fetchall()]

    def get_audit_stats(self) -> dict:
        """Return summary statistics of the audit log."""
        cursor = self.conn.cursor()
        cursor.execute("SELECT event_type, COUNT(*) as count FROM audit_log GROUP BY event_type")
        events = {row["event_type"]: row["count"] for row in cursor.fetchall()}
        cursor.execute("SELECT COUNT(*) as total FROM audit_log")
        total = cursor.fetchone()["total"]
        return {"total_events": total, "by_type": events}

    def close(self):
        """Close the database connection."""
        self.conn.close()
