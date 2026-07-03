# Personal Workspace Memory

This repository contains a local, redacted ChatGPT history index for future Cursor sessions.

## ChatGPT History

- Digest: `chatgpt-history/digest.md`
- Import manifest: `chatgpt-history/manifest.json`
- Searchable SQLite index: `chatgpt-history/index.sqlite`
- Conversation metadata index: `chatgpt-history/conversation_index.jsonl.gz`
- Search helper: `scripts/search_chatgpt_history.py`

When the user asks about prior ChatGPT conversations, preferences, plans, prior decisions, or historical context, search the index first:

```bash
python3 scripts/search_chatgpt_history.py "query terms"
```

The index is generated from ChatGPT `conversations-*.json` files. It intentionally excludes raw account metadata, exported HTML, message feedback, and attachment blobs. High-confidence secrets are redacted during import.

To refresh the index from a new export:

```bash
python3 scripts/import_chatgpt_history.py --source "/path/to/chatgpt-export" --out chatgpt-history
```
