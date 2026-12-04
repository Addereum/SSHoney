#!/usr/bin/env bash
# BagOfHoney database backup
#
# Usage:
#   ./scripts/backup.sh [BACKUP_DIR]
#
# Environment (optional):
#   BAGOFHONEY_DB_CONTAINER  DB container name        (default: bagofhoney-db)
#   HONEY_DB_USER            DB user                  (default: honey)
#   HONEY_DB_NAME            DB name                  (default: honey)
#   HONEY_BACKUP_KEEP_DAYS   retention for backups    (default: 14)
#   HONEY_BACKUP_PASSPHRASE  if set -> AES-256 encrypt the archive
#
# Cron example (host):
#   0 4 * * * /opt/bagofhoney/scripts/backup.sh /var/backups/bagofhoney >> /var/log/bagofhoney-backup.log 2>&1
#
# Restore:
#   gunzip -c bagofhoney-YYYYmmdd-HHMMSS.sql.gz | docker exec -i bagofhoney-db psql -U honey -d honey

set -euo pipefail

BACKUP_DIR="${1:-/var/backups/bagofhoney}"
CONTAINER="${BAGOFHONEY_DB_CONTAINER:-bagofhoney-db}"
DB_USER="${HONEY_DB_USER:-honey}"
DB_NAME="${HONEY_DB_NAME:-honey}"
KEEP_DAYS="${HONEY_BACKUP_KEEP_DAYS:-14}"
PASSPHRASE="${HONEY_BACKUP_PASSPHRASE:-}"

mkdir -p "$BACKUP_DIR"
STAMP="$(date +%Y%m%d-%H%M%S)"
FILE="$BACKUP_DIR/bagofhoney-$STAMP.sql.gz"

# Dump incl. malware blobs (BYTEA is plain table data, comes along)
docker exec "$CONTAINER" pg_dump -U "$DB_USER" -d "$DB_NAME" --no-owner | gzip > "$FILE"

if [[ -n "$PASSPHRASE" ]]; then
    openssl enc -aes-256-cbc -pbkdf2 -salt -in "$FILE" -out "$FILE.enc" -pass pass:"$PASSPHRASE"
    rm -f "$FILE"
    FILE="$FILE.enc"
fi

sha256sum "$FILE" > "$FILE.sha256"

# Retention: delete old backups
find "$BACKUP_DIR" -name 'bagofhoney-*.sql.gz*' -mtime "+$KEEP_DAYS" -delete

echo "[$(date '+%F %T')] Backup OK: $FILE ($(du -h "$FILE" | cut -f1))"
