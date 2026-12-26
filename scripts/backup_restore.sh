#!/usr/bin/env bash
set -euo pipefail

CMD="${1:-}"
BACKUP_DIR="${2:-./backups}"

case "$CMD" in
  backup)
    mkdir -p "$BACKUP_DIR"
    STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
    ARCHIVE="$BACKUP_DIR/auditor-backup-$STAMP.tar.gz"
    TMP_DIR="$(mktemp -d)"
    trap 'rm -rf "$TMP_DIR"' EXIT

    echo "[*] Dumping PostgreSQL databases (defectdojo & orchestrator)..."
    docker compose exec -T postgres pg_dump -U postgres -Fc defectdojo > "$TMP_DIR/defectdojo.dump"
    docker compose exec -T postgres pg_dump -U postgres -Fc orchestrator > "$TMP_DIR/orchestrator.dump"
    cp .env "$TMP_DIR/.env"
    tar -czf "$ARCHIVE" -C "$TMP_DIR" .
    sha256sum "$ARCHIVE" > "$ARCHIVE.sha256" 2>/dev/null || shasum -a 256 "$ARCHIVE" > "$ARCHIVE.sha256"
    echo "[+] Backup written to $ARCHIVE"
    ;;
  restore)
    ARCHIVE="${2:-}"
    if [ -z "$ARCHIVE" ] || [ ! -f "$ARCHIVE" ]; then
      echo "Usage: $0 restore <backup-archive.tar.gz>"
      exit 1
    fi
    TMP_DIR="$(mktemp -d)"
    trap 'rm -rf "$TMP_DIR"' EXIT
    tar -xzf "$ARCHIVE" -C "$TMP_DIR"

    echo "[*] Restoring PostgreSQL databases..."
    docker compose exec -T postgres pg_restore -U postgres --clean --if-exists -d defectdojo < "$TMP_DIR/defectdojo.dump"
    docker compose exec -T postgres pg_restore -U postgres --clean --if-exists -d orchestrator < "$TMP_DIR/orchestrator.dump"
    echo "[+] Restore complete."
    ;;
  *)
    echo "Usage: $0 {backup [dir]|restore <archive.tar.gz>}"
    exit 1
    ;;
esac
