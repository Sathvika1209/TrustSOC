#!/bin/sh
set -eu

DB_PATH="${TRUSTSOC_FEEDBACK_DB:-/data/trustsoc_feedback.sqlite3}"
DATA_DIR="$(dirname "$DB_PATH")"
MODEL_CACHE_DIR="${TRUSTSOC_EMBEDDING_CACHE_DIR:-/models/hf}"
# Test-only overrides for isolated entrypoint unit tests; do not override in
# production because scripts/retrieval_artifacts.py always reads
# /app/data/knowledge_base/mitre_attack.
KB_TARGET_DIR="${TRUSTSOC_KB_TARGET_DIR:-/app/data/knowledge_base/mitre_attack}"
KB_SEED_DIR="${TRUSTSOC_KB_SEED_DIR:-/opt/trustsoc-seed/mitre_attack}"

mkdir -p "$DATA_DIR" "$MODEL_CACHE_DIR" "$KB_TARGET_DIR"

# Seed required MITRE ATT&CK corpus documents into the persistent volume only
# if absent. Fail clearly if a required file is missing from both target and
# seed directories, and never overwrite existing corpus files or FAISS indexes.
for corpus_file in mitre_attack_documents.json detection_evidence.json; do
    target_path="$KB_TARGET_DIR/$corpus_file"
    seed_path="$KB_SEED_DIR/$corpus_file"
    if [ ! -f "$target_path" ]; then
        if [ ! -f "$seed_path" ]; then
            echo "ERROR: Required MITRE corpus file missing in target ($target_path) and seed directory ($seed_path)." >&2
            exit 1
        fi
        cp "$seed_path" "$target_path"
    fi
done

exec "$@"
