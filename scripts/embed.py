"""Embed KEV descriptions and ATT&CK techniques into the documents table.

Upserts: rows that are new get inserted, rows whose text changed get
re-embedded and updated, unchanged rows are skipped. Rows that no longer
exist in the source tables are left in place.

Run after ingest.py:

    uv run --env-file .env scripts/ingest.py
    uv run --env-file .env scripts/embed.py
"""

import hashlib
import json
import os
import sys
import urllib.request

import psycopg

OLLAMA_URL = os.environ.get("OLLAMA_URL", "http://localhost:11434")
MODEL = "nomic-embed-text"
BATCH_SIZE = 64

SCHEMA = """
CREATE EXTENSION IF NOT EXISTS vector;

CREATE TABLE IF NOT EXISTS documents (
    source       text NOT NULL,
    source_id    text NOT NULL,
    content      text NOT NULL,
    content_hash text NOT NULL,
    embedding    vector(768) NOT NULL,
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


def ollama_embed(texts):
    # nomic-embed-text expects a task prefix on each input.
    body = json.dumps({"model": MODEL, "input": ["search_document: " + t for t in texts]})
    req = urllib.request.Request(
        f"{OLLAMA_URL}/api/embed",
        data=body.encode(),
        headers={"Content-Type": "application/json"},
    )
    with urllib.request.urlopen(req) as resp:
        return json.load(resp)["embeddings"]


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
        vectors = ollama_embed([content for _, content, _ in batch])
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
        vectors = ollama_embed([content for _, content, _ in batch])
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

    with psycopg.connect(dsn) as conn:
        conn.execute(SCHEMA)
        conn.commit()
        kev = embed_kev(conn)
        attack = embed_attack(conn)

    print("            inserted  updated  unchanged")
    print(f"kev:        {kev[0]:>8}  {kev[1]:>7}  {kev[2]:>9}")
    print(f"attack:     {attack[0]:>8}  {attack[1]:>7}  {attack[2]:>9}")


if __name__ == "__main__":
    main()
