#!/usr/bin/env python3
"""Offline indexed search and compact AI context packs for so2_dumper."""

from __future__ import annotations

import argparse
import csv
import json
import os
import sqlite3
import sys
from collections import deque
from pathlib import Path
from typing import Any, Iterable


SCHEMA = "so2.query-cache.v1"
SOURCE_NAME = "ai-context.jsonl"
SOURCE_INDEX_NAME = "ai-context-index.csv"
DATABASE_NAME = "so2-index.sqlite"
METHOD_LINKS = {
    "callers",
    "calls",
    "indirect_calls",
    "virtual_calls",
    "callback_targets",
    "propagated_calls",
    "shared_native_methods",
}
FIELD_LINKS = {"fields_read", "fields_written"}


def compact_json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


def encode_pack(pack: dict[str, Any], budget: int) -> bytes:
    records = pack["records"]
    while records:
        pack["record_count"] = len(records)
        pack["used_bytes"] = sum(
            len(compact_json(record).encode("utf-8")) for record in records
        )
        previous_size = -1
        pack["output_bytes"] = 0
        while pack["output_bytes"] != previous_size:
            previous_size = pack["output_bytes"]
            pack["output_bytes"] = len((compact_json(pack) + "\n").encode("utf-8"))
        encoded = (compact_json(pack) + "\n").encode("utf-8")
        if len(encoded) <= budget:
            return encoded
        pack["truncated"] = True
        records.pop()
    raise SystemExit("the root context record exceeds the requested byte budget")


class SymbolStore:
    def __init__(self, directory: Path) -> None:
        self.directory = directory.resolve()
        self.source = self.directory / SOURCE_NAME
        self.source_index = self.directory / SOURCE_INDEX_NAME
        self.database = self.directory / DATABASE_NAME
        if not self.source.is_file():
            raise SystemExit(f"missing {self.source}")

    def source_identity(self) -> tuple[str, str]:
        status = self.source.stat()
        return str(status.st_size), str(status.st_mtime_ns)

    def cache_current(self) -> bool:
        if not self.database.is_file():
            return False
        try:
            with sqlite3.connect(self.database) as connection:
                values = dict(connection.execute("SELECT key,value FROM metadata"))
            size, modified = self.source_identity()
            return (
                values.get("schema") == SCHEMA
                and values.get("source_size") == size
                and values.get("source_mtime_ns") == modified
            )
        except sqlite3.Error:
            return False

    def build(self, force: bool = False) -> dict[str, int]:
        if not force and self.cache_current():
            with sqlite3.connect(self.database) as connection:
                rows = connection.execute("SELECT COUNT(*) FROM symbols").fetchone()[0]
            return {"records": int(rows), "rebuilt": 0}

        temporary = self.database.with_suffix(self.database.suffix + ".tmp")
        temporary.unlink(missing_ok=True)
        connection = sqlite3.connect(temporary)
        try:
            connection.executescript(
                """
                PRAGMA journal_mode=OFF;
                PRAGMA synchronous=OFF;
                PRAGMA temp_store=MEMORY;
                CREATE TABLE metadata(key TEXT PRIMARY KEY, value TEXT NOT NULL);
                CREATE TABLE symbols(
                    kind TEXT NOT NULL,
                    symbol_index INTEGER NOT NULL,
                    fingerprint TEXT NOT NULL,
                    original TEXT NOT NULL,
                    alias TEXT NOT NULL,
                    owner_original TEXT NOT NULL,
                    owner_alias TEXT NOT NULL,
                    rva TEXT NOT NULL,
                    raw_json TEXT NOT NULL,
                    PRIMARY KEY(kind, symbol_index)
                ) WITHOUT ROWID;
                CREATE INDEX symbols_fingerprint ON symbols(fingerprint);
                CREATE INDEX symbols_alias ON symbols(alias COLLATE NOCASE);
                CREATE INDEX symbols_original ON symbols(original COLLATE NOCASE);
                CREATE INDEX symbols_owner_alias ON symbols(owner_alias COLLATE NOCASE);
                CREATE INDEX symbols_owner_original ON symbols(owner_original COLLATE NOCASE);
                CREATE INDEX symbols_rva ON symbols(rva COLLATE NOCASE);
                """
            )
            batch: list[tuple[Any, ...]] = []
            records = 0
            with self.source.open("r", encoding="utf-8") as source:
                for line_number, line in enumerate(source, 1):
                    try:
                        record = json.loads(line)
                    except json.JSONDecodeError as error:
                        raise SystemExit(f"invalid JSONL line {line_number}: {error}") from error
                    kind = str(record.get("kind", ""))
                    index = record.get("index")
                    fingerprint = str(record.get("structural_fingerprint", ""))
                    if not kind or not isinstance(index, int) or not fingerprint.startswith("so2:"):
                        raise SystemExit(f"invalid symbol identity on JSONL line {line_number}")
                    batch.append(
                        (
                            kind,
                            index,
                            fingerprint,
                            str(record.get("original", "")),
                            str(record.get("alias", "")),
                            str(record.get("owner_original", "")),
                            str(record.get("owner_alias", "")),
                            str(record.get("rva", "")),
                            compact_json(record),
                        )
                    )
                    records += 1
                    if len(batch) >= 1000:
                        connection.executemany(
                            "INSERT INTO symbols VALUES(?,?,?,?,?,?,?,?,?)", batch
                        )
                        batch.clear()
            if batch:
                connection.executemany("INSERT INTO symbols VALUES(?,?,?,?,?,?,?,?,?)", batch)
            size, modified = self.source_identity()
            connection.executemany(
                "INSERT INTO metadata(key,value) VALUES(?,?)",
                (("schema", SCHEMA), ("source_size", size), ("source_mtime_ns", modified)),
            )
            connection.commit()
        finally:
            connection.close()
        os.replace(temporary, self.database)
        return {"records": records, "rebuilt": 1}

    def connect(self) -> sqlite3.Connection:
        self.build()
        connection = sqlite3.connect(self.database)
        connection.row_factory = sqlite3.Row
        return connection

    @staticmethod
    def decode(rows: Iterable[sqlite3.Row]) -> list[dict[str, Any]]:
        return [json.loads(row["raw_json"]) for row in rows]

    def find(self, query: str, limit: int = 20) -> list[dict[str, Any]]:
        query = query.strip()
        if not query:
            return []
        with self.connect() as connection:
            if ":" in query and query.split(":", 1)[0] in {
                "type", "field", "property", "event", "method"
            }:
                kind, value = query.split(":", 1)
                if value.isdigit():
                    rows = connection.execute(
                        "SELECT raw_json FROM symbols WHERE kind=? AND symbol_index=?",
                        (kind, int(value)),
                    )
                    return self.decode(rows)
            exact = connection.execute(
                """
                SELECT raw_json FROM symbols
                WHERE fingerprint=? OR alias=? COLLATE NOCASE OR original=? COLLATE NOCASE
                   OR rva=? COLLATE NOCASE
                ORDER BY CASE WHEN fingerprint=? THEN 0 WHEN alias=? COLLATE NOCASE THEN 1 ELSE 2 END,
                         kind, symbol_index
                LIMIT ?
                """,
                (query, query, query, query, query, query, limit),
            ).fetchall()
            if exact:
                return self.decode(exact)
            pattern = f"%{query}%"
            rows = connection.execute(
                """
                SELECT raw_json FROM symbols
                WHERE alias LIKE ? COLLATE NOCASE OR original LIKE ? COLLATE NOCASE
                   OR owner_alias LIKE ? COLLATE NOCASE OR owner_original LIKE ? COLLATE NOCASE
                   OR raw_json LIKE ? COLLATE NOCASE
                ORDER BY kind, symbol_index LIMIT ?
                """,
                (pattern, pattern, pattern, pattern, pattern, limit),
            )
            return self.decode(rows)

    def get(self, connection: sqlite3.Connection, kind: str, index: int) -> dict[str, Any] | None:
        row = connection.execute(
            "SELECT raw_json FROM symbols WHERE kind=? AND symbol_index=?", (kind, index)
        ).fetchone()
        return json.loads(row[0]) if row else None

    def owner_type(
        self, connection: sqlite3.Connection, record: dict[str, Any]
    ) -> dict[str, Any] | None:
        owner_alias = str(record.get("owner_alias", ""))
        owner_original = str(record.get("owner_original", ""))
        if not owner_alias and not owner_original:
            return None
        row = connection.execute(
            """
            SELECT raw_json FROM symbols WHERE kind='type'
              AND (alias=? COLLATE NOCASE OR original=? COLLATE NOCASE)
            ORDER BY symbol_index LIMIT 1
            """,
            (owner_alias, owner_original),
        ).fetchone()
        return json.loads(row[0]) if row else None

    def members(
        self, connection: sqlite3.Connection, record: dict[str, Any], limit: int = 160
    ) -> list[dict[str, Any]]:
        if record.get("kind") != "type":
            return []
        alias = str(record.get("alias", ""))
        original = str(record.get("original", ""))
        rows = connection.execute(
            """
            SELECT raw_json FROM symbols WHERE kind!='type'
              AND (owner_alias=? COLLATE NOCASE OR owner_original=? COLLATE NOCASE)
            ORDER BY kind, symbol_index LIMIT ?
            """,
            (alias, original, limit),
        )
        return self.decode(rows)

    def linked(self, connection: sqlite3.Connection, record: dict[str, Any]) -> list[dict[str, Any]]:
        result: list[dict[str, Any]] = []
        owner = self.owner_type(connection, record)
        if owner:
            result.append(owner)
        result.extend(self.members(connection, record))
        for key in METHOD_LINKS | FIELD_LINKS | {"readers", "writers"}:
            values = record.get(key, [])
            if not isinstance(values, list):
                continue
            target_kind = "field" if key in FIELD_LINKS else "method"
            for value in values:
                index = value.get("index") if isinstance(value, dict) else value
                if isinstance(index, int):
                    linked = self.get(connection, target_kind, index)
                    if linked:
                        result.append(linked)
        return result

    def context(self, query: str, depth: int, budget: int) -> dict[str, Any]:
        roots = self.find(query, limit=8)
        if not roots:
            raise SystemExit(f"symbol not found: {query}")
        selected: list[dict[str, Any]] = []
        queued: set[tuple[str, int]] = set()
        queue: deque[tuple[dict[str, Any], int]] = deque()
        for root in roots:
            key = (str(root["kind"]), int(root["index"]))
            if key not in queued:
                queued.add(key)
                queue.append((root, 0))
        used = 0
        truncated = False
        with self.connect() as connection:
            while queue:
                record, level = queue.popleft()
                encoded = compact_json(record).encode("utf-8")
                if selected and used + len(encoded) > budget:
                    truncated = True
                    continue
                selected.append(record)
                used += len(encoded)
                if level >= depth:
                    continue
                for linked in self.linked(connection, record):
                    key = (str(linked["kind"]), int(linked["index"]))
                    if key not in queued:
                        queued.add(key)
                        queue.append((linked, level + 1))
        return {
            "schema": "so2.ai-pack.v1",
            "query": query,
            "depth": depth,
            "budget_bytes": budget,
            "used_bytes": used,
            "truncated": truncated,
            "record_count": len(selected),
            "records": selected,
        }

    def verify_offset_index(self) -> dict[str, int]:
        if not self.source_index.is_file():
            raise SystemExit(f"missing {self.source_index}")
        checked = 0
        expected_offset = 0
        with self.source.open("rb") as source, self.source_index.open(
            "r", encoding="utf-8", newline=""
        ) as index_file:
            reader = csv.DictReader(index_file)
            if reader.fieldnames != [
                "schema", "kind", "index", "structural_fingerprint", "offset", "length"
            ]:
                raise SystemExit("invalid ai-context-index.csv header")
            for row in reader:
                offset = int(row["offset"])
                length = int(row["length"])
                if (
                    row["schema"] != "so2.ai-context-index.v1"
                    or offset != expected_offset
                    or length <= 0
                ):
                    raise SystemExit(f"invalid index span at record {checked + 1}")
                source.seek(offset)
                raw = source.read(length)
                record = json.loads(raw)
                if (
                    record.get("kind") != row["kind"]
                    or int(record.get("index", -1)) != int(row["index"])
                    or record.get("structural_fingerprint") != row["structural_fingerprint"]
                ):
                    raise SystemExit(f"index mismatch at record {checked + 1}")
                checked += 1
                expected_offset += length
            source.seek(0, os.SEEK_END)
            if checked == 0 or source.tell() != expected_offset:
                raise SystemExit("AI context index does not cover the complete JSONL file")
        return {"records": checked}


def store_from_args(args: argparse.Namespace) -> SymbolStore:
    return SymbolStore(Path(args.directory))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--directory", default=str(Path(__file__).resolve().parent), help="dump directory"
    )
    commands = parser.add_subparsers(dest="command", required=True)

    index = commands.add_parser("index", help="build or refresh the SQLite cache")
    index.add_argument("--force", action="store_true")

    find = commands.add_parser("find", help="find symbols by name, RVA or fingerprint")
    find.add_argument("query")
    find.add_argument("--limit", type=int, default=20)

    context = commands.add_parser("context", help="build a compact graph-aware AI pack")
    context.add_argument("query")
    context.add_argument("--depth", type=int, default=2, choices=range(0, 5))
    context.add_argument("--budget", type=int, default=1_000_000)
    context.add_argument("--output", default="ai-prompt.json")

    commands.add_parser("verify", help="verify every byte offset in ai-context-index.csv")
    args = parser.parse_args()
    store = store_from_args(args)

    if args.command == "index":
        print(json.dumps(store.build(force=args.force), indent=2))
    elif args.command == "find":
        print(json.dumps(store.find(args.query, args.limit), ensure_ascii=False, indent=2))
    elif args.command == "context":
        if args.budget < 16_384 or args.budget > 64_000_000:
            raise SystemExit("budget must be between 16384 and 64000000 bytes")
        pack = store.context(args.query, args.depth, args.budget)
        encoded = encode_pack(pack, args.budget)
        output = Path(args.output)
        if not output.is_absolute():
            output = store.directory / output
        temporary = output.with_suffix(output.suffix + ".tmp")
        temporary.write_bytes(encoded)
        os.replace(temporary, output)
        print(f"{output}: {pack['record_count']} records, {pack['output_bytes']} bytes")
    elif args.command == "verify":
        print(json.dumps(store.verify_offset_index(), indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
