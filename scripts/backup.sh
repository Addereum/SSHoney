#!/usr/bin/env bash
# BagOfHoney database backup
#
# Usage:
#   ./scripts/backup.sh [BACKUP_DIR] [--no-blobs]
#
#     --no-blobs   skip malware_downloads + file_uploads (fast meta-only backup;
#                  blobs should be backed up separately, they are the slow part)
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

BACKUP_DIR="/var/backups/bagofhoney"
NO_BLOBS=0

for arg in "$@"; do
    case "$arg" in
        --no-blobs) NO_BLOBS=1 ;;
        *) BACKUP_DIR="$arg" ;;
    esac
done

CONTAINER="${BAGOFHONEY_DB_CONTAINER:-bagofhoney-db}"
DB_USER="${HONEY_DB_USER:-honey}"
DB_NAME="${HONEY_DB_NAME:-honey}"
KEEP_DAYS="${HONEY_BACKUP_KEEP_DAYS:-14}"
PASSPHRASE="${HONEY_BACKUP_PASSPHRASE:-}"

# Use pigz (parallel gzip) if available, otherwise plain gzip
GZIP_CMD="gzip"
command -v pigz >/dev/null 2>&1 && GZIP_CMD="pigz -p 4"

mkdir -p "$BACKUP_DIR"
STAMP="$(date +%Y%m%d-%H%M%S)"
SUFFIX=""
DUMP_ARGS=(pg_dump -U "$DB_USER" -d "$DB_NAME" --no-owner)

if [[ "$NO_BLOBS" == "1" ]]; then
    DUMP_ARGS+=(--exclude-table=malware_downloads --exclude-table=file_uploads)
    SUFFIX="-metabackup"
fi

FILE="$BACKUP_DIR/bagofhoney-$STAMP$SUFFIX.sql.gz"

docker exec "$CONTAINER" "${DUMP_ARGS[@]}" | $GZIP_CMD > "$FILE"

if [[ -n "$PASSPHRASE" ]]; then
    openssl enc -aes-256-cbc -pbkdf2 -salt -in "$FILE" -out "$FILE.enc" -pass pass:"$PASSPHRASE"
    rm -f "$FILE"
    FILE="$FILE.enc"
fi

sha256sum "$FILE" > "$FILE.sha256"

# Retention: delete old backups
find "$BACKUP_DIR" -name 'bagofhoney-*.sql.gz*' -mtime "+$KEEP_DAYS" -delete

echo "[$(date '+%F %T')] Backup OK: $FILE ($(du -h "$FILE" | cut -f1))"
