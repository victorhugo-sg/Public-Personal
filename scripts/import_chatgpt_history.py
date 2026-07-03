#!/usr/bin/env python3
"""Import a ChatGPT data export into a local, searchable memory index."""

from __future__ import annotations

import argparse
import collections
import datetime as dt
import gzip
import hashlib
import json
import re
import sqlite3
from pathlib import Path
from typing import Any


STOPWORDS = {
    "about",
    "after",
    "again",
    "also",
    "and",
    "are",
    "assistant",
    "because",
    "been",
    "but",
    "can",
    "chatgpt",
    "could",
    "does",
    "for",
    "from",
    "get",
    "had",
    "has",
    "have",
    "help",
    "her",
    "here",
    "him",
    "his",
    "how",
    "into",
    "just",
    "like",
    "make",
    "message",
    "messages",
    "more",
    "need",
    "not",
    "now",
    "one",
    "our",
    "out",
    "please",
    "response",
    "responses",
    "should",
    "system",
    "than",
    "that",
    "the",
    "their",
    "them",
    "then",
    "there",
    "they",
    "this",
    "use",
    "user",
    "was",
    "what",
    "when",
    "where",
    "which",
    "who",
    "why",
    "will",
    "with",
    "would",
    "you",
    "your",
}

CATEGORY_RULES = {
    "Security, Microsoft, And Sweetgreen Ops": [
        "sentinel",
        "defender",
        "azure",
        "entra",
        "intune",
        "sweetgreen",
        "cyber",
        "mdca",
        "kql",
        "security",
    ],
    "HugoQi, Content, And Brand Building": [
        "hugoqi",
        "instagram",
        "carousel",
        "brand",
        "launch",
        "content",
        "security lane",
        "operator",
    ],
    "Software Engineering And AI Tooling": [
        "cursor",
        "python",
        "script",
        "agent",
        "api",
        "github",
        "code",
        "mcp",
        "automation",
    ],
    "Business, Finance, And Administration": [
        "invoice",
        "tax",
        "business",
        "contract",
        "bank",
        "finance",
        "payment",
        "estate",
    ],
    "Personal Planning And Learning": [
        "lesson",
        "golf",
        "travel",
        "family",
        "fitness",
        "learning",
        "study",
        "resume",
    ],
}

SECRET_PATTERNS = [
    (
        "private_key_block",
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
            re.DOTALL,
        ),
    ),
    ("openai_api_key", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b")),
    ("github_token", re.compile(r"\bgh[oprstuw]_[A-Za-z0-9_]{20,}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{20,}\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("stripe_live_key", re.compile(r"\b(?:sk|rk)_live_[0-9A-Za-z]{16,}\b")),
    ("aws_access_key_id", re.compile(r"\bA[KS]IA[0-9A-Z]{16}\b")),
    (
        "jwt",
        re.compile(
            r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"
        ),
    ),
    (
        "bearer_token",
        re.compile(r"\bBearer\s+[A-Za-z0-9._~+/=-]{24,}\b", re.IGNORECASE),
    ),
    (
        "env_secret_assignment",
        re.compile(
            r"\b([A-Z0-9_]*(?:SECRET|TOKEN|PASSWORD|PASSWD|API_KEY|ACCESS_KEY)[A-Z0-9_]*)\s*=\s*([^\s\"']{8,})"
        ),
    ),
]


def utc_iso(timestamp: Any) -> str | None:
    if not isinstance(timestamp, (int, float)):
        return None
    return dt.datetime.fromtimestamp(timestamp, tz=dt.UTC).replace(microsecond=0).isoformat()


def source_fingerprint(files: list[Path]) -> str:
    digest = hashlib.sha256()
    for file_path in files:
        digest.update(file_path.name.encode("utf-8"))
        digest.update(str(file_path.stat().st_size).encode("ascii"))
    return digest.hexdigest()


def extract_text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    if isinstance(value, (int, float, bool)):
        return str(value)
    if isinstance(value, list):
        return "\n".join(part for item in value if (part := extract_text(item)))
    if isinstance(value, dict):
        if isinstance(value.get("text"), str):
            return value["text"]
        if isinstance(value.get("content"), str):
            return value["content"]
        if "parts" in value:
            return extract_text(value["parts"])
        if "result" in value:
            return extract_text(value["result"])
        if "name" in value and "mime_type" in value:
            return f"[attached file: {value.get('name')}]"
    return ""


def message_text(message: dict[str, Any]) -> str:
    content = message.get("content") or {}
    text = extract_text(content.get("parts"))
    if text:
        return text.strip()
    return extract_text(content).strip()


def iter_messages(conversation: dict[str, Any]) -> list[dict[str, Any]]:
    messages = []
    for node in (conversation.get("mapping") or {}).values():
        message = node.get("message")
        if not isinstance(message, dict):
            continue
        text = message_text(message)
        if not text:
            continue
        author = message.get("author") or {}
        role = author.get("role") or author.get("name") or "unknown"
        messages.append(
            {
                "id": message.get("id") or node.get("id"),
                "create_time": message.get("create_time"),
                "create_time_iso": utc_iso(message.get("create_time")),
                "role": role,
                "text": text,
            }
        )
    return sorted(messages, key=lambda m: (m.get("create_time") is None, m.get("create_time") or 0))


def redact(text: str, counts: collections.Counter[str]) -> str:
    redacted = text
    for name, pattern in SECRET_PATTERNS:
        if name == "env_secret_assignment":
            def replace_env(match: re.Match[str]) -> str:
                counts[name] += 1
                return f"{match.group(1)}=[REDACTED:{name}]"

            redacted = pattern.sub(replace_env, redacted)
            continue

        def replace(match: re.Match[str]) -> str:
            counts[name] += 1
            return f"[REDACTED:{name}]"

        redacted = pattern.sub(replace, redacted)
    return redacted


def words(text: str) -> list[str]:
    result = []
    for raw_token in re.findall(r"[a-z][a-z0-9+.#-]{2,}", text.lower()):
        token = raw_token.strip(".#+-")
        if (
            not token
            or token in STOPWORDS
            or token.startswith("http")
            or re.fullmatch(r"t\d+", token)
        ):
            continue
        result.append(token)
    return result


def top_keywords(text: str, limit: int = 12) -> list[str]:
    counts = collections.Counter(words(text))
    return [word for word, _ in counts.most_common(limit)]


def classify(title: str, text: str) -> str:
    haystack = f"{title}\n{text[:5000]}".lower()
    scores: dict[str, int] = {}
    for category, needles in CATEGORY_RULES.items():
        scores[category] = sum(haystack.count(needle) for needle in needles)
    best, score = max(scores.items(), key=lambda item: item[1])
    return best if score else "General Reference"


def create_schema(conn: sqlite3.Connection) -> None:
    conn.executescript(
        """
        PRAGMA journal_mode = WAL;

        DROP TABLE IF EXISTS conversations;
        DROP TABLE IF EXISTS messages;
        DROP TABLE IF EXISTS import_metadata;
        DROP TABLE IF EXISTS redactions;
        DROP TABLE IF EXISTS messages_fts;

        CREATE TABLE conversations (
            id TEXT PRIMARY KEY,
            title TEXT,
            create_time TEXT,
            update_time TEXT,
            model TEXT,
            source_file TEXT,
            category TEXT,
            message_count INTEGER,
            user_message_count INTEGER,
            assistant_message_count INTEGER,
            keywords TEXT,
            excerpt TEXT
        );

        CREATE TABLE messages (
            rowid INTEGER PRIMARY KEY,
            conversation_id TEXT NOT NULL,
            message_id TEXT,
            role TEXT,
            create_time TEXT,
            text TEXT,
            FOREIGN KEY (conversation_id) REFERENCES conversations(id)
        );

        CREATE TABLE import_metadata (
            key TEXT PRIMARY KEY,
            value TEXT
        );

        CREATE TABLE redactions (
            kind TEXT PRIMARY KEY,
            count INTEGER NOT NULL
        );

        CREATE VIRTUAL TABLE messages_fts USING fts5(
            role,
            text,
            content='messages',
            content_rowid='rowid'
        );
        """
    )


def write_digest(
    out_dir: Path,
    manifest: dict[str, Any],
    conversation_rows: list[dict[str, Any]],
    category_counts: collections.Counter[str],
    keyword_counts: collections.Counter[str],
) -> None:
    newest = max((row.get("update_time") or "" for row in conversation_rows), default="")
    oldest = min((row.get("create_time") or "" for row in conversation_rows if row.get("create_time")), default="")
    top_titles = sorted(
        conversation_rows,
        key=lambda row: row.get("message_count", 0),
        reverse=True,
    )[:20]

    lines = [
        "# ChatGPT History Digest",
        "",
        "This digest was generated from the ChatGPT export and pairs with the local SQLite full-text index.",
        "",
        "## Snapshot",
        "",
        f"- Conversations indexed: {manifest['conversation_count']}",
        f"- Messages indexed: {manifest['message_count']}",
        f"- Source conversation JSON files: {manifest['source_conversation_files']}",
        f"- Conversation JSON bytes: {manifest['source_conversation_bytes']}",
        f"- Export fingerprint: `{manifest['source_fingerprint']}`",
        f"- Oldest conversation timestamp: {oldest or 'unknown'}",
        f"- Newest conversation timestamp: {newest or 'unknown'}",
        f"- Redactions applied: {sum(manifest['redactions'].values())}",
        "",
        "## Main Themes",
        "",
    ]
    for category, count in category_counts.most_common():
        lines.append(f"- {category}: {count} conversations")
    lines.extend(
        [
            "",
            "## High-Signal Keywords",
            "",
            ", ".join(word for word, _ in keyword_counts.most_common(75)) or "None",
            "",
            "## Largest Conversations",
            "",
        ]
    )
    for row in top_titles:
        title = row["title"] or "Untitled"
        category = row["category"]
        count = row["message_count"]
        updated = row.get("update_time") or "unknown"
        lines.append(f"- {title} ({category}, {count} messages, updated {updated})")
    lines.extend(
        [
            "",
            "## How To Search",
            "",
            "Run:",
            "",
            "```bash",
            "python3 scripts/search_chatgpt_history.py \"sentinel incident\"",
            "```",
            "",
            "The index intentionally excludes `user.json`, `user_settings.json`, `chat.html`, and attachment blobs. High-confidence secrets in conversation text are redacted before storage.",
        ]
    )
    (out_dir / "digest.md").write_text("\n".join(lines) + "\n", encoding="utf-8")


def import_history(source_dir: Path, out_dir: Path) -> dict[str, Any]:
    out_dir.mkdir(parents=True, exist_ok=True)
    db_path = out_dir / "index.sqlite"
    for suffix in ("", "-wal", "-shm"):
        candidate = Path(f"{db_path}{suffix}")
        if candidate.exists():
            candidate.unlink()

    conversation_files = sorted(source_dir.glob("conversations-*.json"))
    if not conversation_files:
        raise SystemExit(f"No conversations-*.json files found in {source_dir}")

    redaction_counts: collections.Counter[str] = collections.Counter()
    category_counts: collections.Counter[str] = collections.Counter()
    keyword_counts: collections.Counter[str] = collections.Counter()
    conversation_rows: list[dict[str, Any]] = []
    message_count = 0

    conn = sqlite3.connect(db_path)
    create_schema(conn)

    jsonl_path = out_dir / "conversation_index.jsonl.gz"
    with gzip.open(jsonl_path, "wt", encoding="utf-8") as jsonl:
        for file_path in conversation_files:
            conversations = json.loads(file_path.read_text(encoding="utf-8"))
            for conversation in conversations:
                messages = iter_messages(conversation)
                redacted_messages = []
                for message in messages:
                    redacted_text = redact(message["text"], redaction_counts)
                    redacted = {**message, "text": redacted_text}
                    redacted_messages.append(redacted)

                title = redact(conversation.get("title") or "Untitled", redaction_counts)
                full_text = "\n\n".join(
                    f"[{message['create_time_iso'] or 'unknown'} {message['role']}]\n{message['text']}"
                    for message in redacted_messages
                )
                keywords = top_keywords(f"{title}\n{full_text}")
                keyword_counts.update(keywords)
                category = classify(title, full_text)
                category_counts[category] += 1
                user_messages = sum(1 for message in redacted_messages if message["role"] == "user")
                assistant_messages = sum(
                    1 for message in redacted_messages if message["role"] == "assistant"
                )
                excerpt = re.sub(r"\s+", " ", full_text).strip()[:600]
                row = {
                    "id": conversation.get("conversation_id") or conversation.get("id"),
                    "title": title,
                    "create_time": utc_iso(conversation.get("create_time")),
                    "update_time": utc_iso(conversation.get("update_time")),
                    "model": conversation.get("default_model_slug"),
                    "source_file": file_path.name,
                    "category": category,
                    "message_count": len(redacted_messages),
                    "user_message_count": user_messages,
                    "assistant_message_count": assistant_messages,
                    "keywords": keywords,
                    "excerpt": excerpt,
                    "full_text": full_text,
                }
                conversation_rows.append(row)
                jsonl.write(
                    json.dumps(
                        {key: value for key, value in row.items() if key != "full_text"},
                        ensure_ascii=True,
                    )
                    + "\n"
                )
                conn.execute(
                    """
                    INSERT INTO conversations (
                        id, title, create_time, update_time, model, source_file, category,
                        message_count, user_message_count, assistant_message_count,
                        keywords, excerpt
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        row["id"],
                        row["title"],
                        row["create_time"],
                        row["update_time"],
                        row["model"],
                        row["source_file"],
                        row["category"],
                        row["message_count"],
                        row["user_message_count"],
                        row["assistant_message_count"],
                        json.dumps(row["keywords"], ensure_ascii=True),
                        row["excerpt"],
                    ),
                )
                for message in redacted_messages:
                    conn.execute(
                        """
                        INSERT INTO messages (conversation_id, message_id, role, create_time, text)
                        VALUES (?, ?, ?, ?, ?)
                        """,
                        (
                            row["id"],
                            message.get("id"),
                            message.get("role"),
                            message.get("create_time_iso"),
                            message.get("text"),
                        ),
                    )
                message_count += len(redacted_messages)

    conn.execute("INSERT INTO messages_fts(messages_fts) VALUES('rebuild')")

    manifest = {
        "generated_at": dt.datetime.now(tz=dt.UTC).replace(microsecond=0).isoformat(),
        "source_directory": str(source_dir),
        "source_conversation_files": len(conversation_files),
        "source_conversation_bytes": sum(file_path.stat().st_size for file_path in conversation_files),
        "source_fingerprint": source_fingerprint(conversation_files),
        "conversation_count": len(conversation_rows),
        "message_count": message_count,
        "database": str(db_path.relative_to(Path.cwd())) if out_dir.is_relative_to(Path.cwd()) else str(db_path),
        "conversation_index": str(jsonl_path.relative_to(Path.cwd())) if out_dir.is_relative_to(Path.cwd()) else str(jsonl_path),
        "redactions": dict(sorted(redaction_counts.items())),
        "excluded_export_files": [
            "chat.html",
            "conversation_asset_file_names.json",
            "export_manifest.json",
            "library_files.json",
            "message_feedback.json",
            "user.json",
            "user_settings.json",
            "file-*.dat",
        ],
    }

    for key, value in manifest.items():
        conn.execute(
            "INSERT INTO import_metadata(key, value) VALUES(?, ?)",
            (key, json.dumps(value, ensure_ascii=True)),
        )
    for kind, count in redaction_counts.items():
        conn.execute("INSERT INTO redactions(kind, count) VALUES(?, ?)", (kind, count))
    conn.commit()
    conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    conn.execute("VACUUM")
    conn.close()

    (out_dir / "manifest.json").write_text(
        json.dumps(manifest, indent=2, sort_keys=True, ensure_ascii=True) + "\n",
        encoding="utf-8",
    )
    write_digest(out_dir, manifest, conversation_rows, category_counts, keyword_counts)
    return manifest


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", required=True, type=Path, help="ChatGPT export directory")
    parser.add_argument("--out", default=Path("chatgpt-history"), type=Path, help="Output directory")
    args = parser.parse_args()
    manifest = import_history(args.source.expanduser().resolve(), args.out.resolve())
    print(json.dumps(manifest, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
