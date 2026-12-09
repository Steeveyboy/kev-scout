"""Embed KEV descriptions and ATT&CK techniques into the documents table.

Upserts: rows that are new get inserted, rows whose text changed get
re-embedded and updated, unchanged rows are skipped. Rows that no longer
exist in the source tables are left in place.

Run after ingest.py:

    uv run --env-file .env scripts/ingest.py
    uv run --env-file .env scripts/embed.py

After changing EMBED_MODEL, the stored vectors no longer match new queries.
Drop and re-embed everything (the documents table is derived data):

    uv run --env-file .env scripts/embed.py --rebuild

Before changing this file, read the rules in .github/ingestion-plan.md
("Rules for changing ingest and embed").
"""

import hashlib
import json
import os
import sys
import urllib.error
import urllib.request

import psycopg

# Same settings as app/tools.py: any OpenAI-compatible base URL (before /embeddings),
# defaulting to the chat endpoint and key.
EMBED_API_ENDPOINT = (
    os.environ.get("EMBED_API_ENDPOINT")
    or os.environ.get("LLM_API_ENDPOINT", "http://localhost:11434/v1")
).rstrip("/")
EMBED_API_KEY = os.environ.get("EMBED_API_KEY") or os.environ.get("LLM_API_KEY", "")
MODEL = os.environ.get("EMBED_MODEL", "nomic-embed-text")
DIM = int(os.environ.get("EMBED_DIM", "768"))  # vector length the model returns
BATCH_SIZE = 64

# pgvector's HNSW index supports up to 2000 dimensions.
SCHEMA = f"""
CREATE EXTENSION IF NOT EXISTS vector;

CREATE TABLE IF NOT EXISTS documents (
    source       text NOT NULL,
    source_id    text NOT NULL,
    content      text NOT NULL,
    content_hash text NOT NULL,
    embedding    vector({DIM}) NOT NULL,
    updated_at   timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (source, source_id)
);
CREATE INDEX IF NOT EXISTS documents_embedding_idx
    ON documents USING hnsw (embedding vector_cosine_ops);
"""

UPSERT = """
INSERT INTO documents (source, source_id, content, content_hash, embedding)
VALUES (%s, %s, %s, %s, %s::vector)
ON CONFLICT (source, source_id) DO UPDATE SET
    content      = EXCLUDED.content,
    content_hash = EXCLUDED.content_hash,
    embedding    = EXCLUDED.embedding,
    updated_at   = now()
"""


def embed(texts):
    # nomic models expect a task prefix on each input; others take the text as is.
    prefix = "search_document: " if "nomic" in MODEL else ""
    body = json.dumps({"model": MODEL, "input": [prefix + t for t in texts]})
    headers = {"Content-Type": "application/json"}
    if EMBED_API_KEY:
        headers["Authorization"] = f"Bearer {EMBED_API_KEY}"
    req = urllib.request.Request(f"{EMBED_API_ENDPOINT}/embeddings", data=body.encode(), headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=120) as resp:
            data = json.load(resp)["data"]
    except urllib.error.HTTPError as e:
        sys.exit(f"embedding API error {e.code} from {e.url}: {e.read()[:300].decode(errors='replace')}")
    vectors = [d["embedding"] for d in sorted(data, key=lambda d: d["index"])]
    if len(vectors[0]) != DIM:
        sys.exit(f"{MODEL} returns {len(vectors[0])}-dimension vectors, but EMBED_DIM is {DIM}. "
                 f"Set EMBED_DIM={len(vectors[0])} and run with --rebuild.")
    return vectors


def column_dim(conn):
    """Dimension of the existing documents.embedding column, or None if there is no table."""
    row = conn.execute(
        """
        SELECT atttypmod FROM pg_attribute
        WHERE attrelid = to_regclass('documents') AND attname = 'embedding'
        """
    ).fetchone()
    return row[0] if row else None


def embed_kev(conn):
    with conn.cursor() as cur:
        cur.execute("SELECT cve_id, vulnerability_name, short_description FROM kev")
        rows = cur.fetchall()
        if not rows:
            sys.exit("kev table is empty, run scripts/ingest.py first")
        cur.execute("SELECT source_id, content_hash FROM documents WHERE source = 'kev'")
        existing = dict(cur.fetchall())

    todo = []
    for cve_id, name, description in rows:
        content = f"{name}\n\n{description}"
        content_hash = hashlib.sha256(content.encode()).hexdigest()
        if existing.get(cve_id) != content_hash:
            todo.append((cve_id, content, content_hash))

    inserted = sum(1 for cve_id, _, _ in todo if cve_id not in existing)
    updated = len(todo) - inserted

    for i in range(0, len(todo), BATCH_SIZE):
        batch = todo[i : i + BATCH_SIZE]
        vectors = embed([content for _, content, _ in batch])
        with conn.cursor() as cur:
            cur.executemany(
                UPSERT,
                [
                    ("kev", cve_id, content, content_hash, str(vector))
                    for (cve_id, content, content_hash), vector in zip(batch, vectors)
                ],
            )
        conn.commit()
        print(f"  kev: {i + len(batch)}/{len(todo)} embedded")

    return inserted, updated, len(rows) - len(todo)


def embed_attack(conn):
    with conn.cursor() as cur:
        cur.execute("SELECT technique_id, name, description FROM attack_techniques")
        rows = cur.fetchall()
        if not rows:
            sys.exit("attack_techniques table is empty, run scripts/ingest.py first")
        cur.execute("SELECT source_id, content_hash FROM documents WHERE source = 'attack'")
        existing = dict(cur.fetchall())

    todo = []
    for technique_id, name, description in rows:
        content = f"{name}\n\n{description}"
        content_hash = hashlib.sha256(content.encode()).hexdigest()
        if existing.get(technique_id) != content_hash:
            todo.append((technique_id, content, content_hash))

    inserted = sum(1 for technique_id, _, _ in todo if technique_id not in existing)
    updated = len(todo) - inserted

    for i in range(0, len(todo), BATCH_SIZE):
        batch = todo[i : i + BATCH_SIZE]
        vectors = embed([content for _, content, _ in batch])
        with conn.cursor() as cur:
            cur.executemany(
                UPSERT,
                [
                    ("attack", technique_id, content, content_hash, str(vector))
                    for (technique_id, content, content_hash), vector in zip(batch, vectors)
                ],
            )
        conn.commit()
        print(f"  attack: {i + len(batch)}/{len(todo)} embedded")

    return inserted, updated, len(rows) - len(todo)


def main():
    dsn = os.environ.get("DATABASE_URL")
    if not dsn:
        sys.exit("DATABASE_URL is not set (see .env.example)")

    with psycopg.connect(dsn, connect_timeout=30, options="-c lock_timeout=60000") as conn:
        if "--rebuild" in sys.argv[1:]:
            print("--rebuild: dropping the documents table")
            conn.execute("DROP TABLE IF EXISTS documents")
        existing_dim = column_dim(conn)
        if existing_dim is not None and existing_dim != DIM:
            sys.exit(f"documents.embedding is vector({existing_dim}) but EMBED_DIM is {DIM}. "
                     "Run with --rebuild to re-embed everything with the new model.")
        conn.execute(SCHEMA)
        conn.commit()
        print(f"embedding with {MODEL} ({DIM} dims) via {EMBED_API_ENDPOINT}")
        kev = embed_kev(conn)
        attack = embed_attack(conn)

    print("            inserted  updated  unchanged")
    print(f"kev:        {kev[0]:>8}  {kev[1]:>7}  {kev[2]:>9}")
    print(f"attack:     {attack[0]:>8}  {attack[1]:>7}  {attack[2]:>9}")


if __name__ == "__main__":
    main()
