#!/usr/bin/env python3
"""Search the local ChatGPT history SQLite index."""

from __future__ import annotations

import argparse
import re
import sqlite3
import textwrap
from pathlib import Path


DEFAULT_DB = Path(__file__).resolve().parents[1] / "chatgpt-history" / "index.sqlite"


def fts_query(query: str) -> str:
    terms = re.findall(r"[A-Za-z0-9_+.#-]{2,}", query)
    if not terms:
        return query
    return " OR ".join(f'"{term}"' for term in terms[:12])


def search(db_path: Path, query: str, limit: int) -> list[sqlite3.Row]:
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    try:
        return conn.execute(
            """
            SELECT
                conversations.title,
                conversations.category,
                conversations.update_time,
                messages.role,
                messages.create_time,
                snippet(messages_fts, 1, '[', ']', ' ... ', 32) AS snippet,
                bm25(messages_fts) AS score
            FROM messages_fts
            JOIN messages ON messages_fts.rowid = messages.rowid
            JOIN conversations ON messages.conversation_id = conversations.id
            WHERE messages_fts MATCH ?
            ORDER BY score
            LIMIT ?
            """,
            (fts_query(query), limit),
        ).fetchall()
    finally:
        conn.close()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("query", help="Search query")
    parser.add_argument("--db", type=Path, default=DEFAULT_DB, help="SQLite index path")
    parser.add_argument("--limit", type=int, default=10, help="Maximum result count")
    args = parser.parse_args()

    rows = search(args.db.expanduser().resolve(), args.query, args.limit)
    if not rows:
        print("No matches.")
        return

    for index, row in enumerate(rows, 1):
        title = row["title"] or "Untitled"
        updated = row["update_time"] or "unknown"
        role = row["role"] or "unknown"
        snippet = re.sub(r"\s+", " ", row["snippet"] or "").strip()
        print(f"{index}. {title}")
        print(f"   Category: {row['category']} | Role: {role} | Updated: {updated}")
        print(textwrap.fill(snippet, width=100, initial_indent="   ", subsequent_indent="   "))
        print()


if __name__ == "__main__":
    main()
