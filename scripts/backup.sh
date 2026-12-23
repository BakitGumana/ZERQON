#!/usr/bin/env bash
# ZERQON backup: dump the Postgres database (and optionally the data dir)
# with timestamped output and rotation.
#
#   scripts/backup.sh                 # db dump only, keep 14
#   scripts/backup.sh --with-data     # db dump + ./data archive, keep 14
#   scripts/backup.sh --keep 7        # db dump only, keep 7
#
# Restore (with the postgres service running and the target db empty):
#   gunzip -c backups/zerqon-db-<ts>.sql.gz | \
#     docker compose exec -T postgres sh -c 'exec psql -U "$POSTGRES_USER" -d "$POSTGRES_DB"'
#
# The data dir holds spilled HTTP/TCP traffic blobs, task working files and
# LLM transcripts; a database backup alone does not restore those.
set -euo pipefail

cd "$(dirname "$0")/.."

KEEP=14
WITH_DATA=0
for arg in "$@"; do
  case "$arg" in
    --with-data) WITH_DATA=1 ;;
    --keep) KEEP="${2:-14}"; shift 2 >/dev/null 2>&1 || shift $(( ${#@} > 0 ? 1 : 0 )) ;;
    [0-9]*) KEEP="$arg" ;;
    *) echo "usage: $0 [--with-data] [--keep N]" >&2; exit 2 ;;
  esac
done

TS="$(date -u +%Y%m%d-%H%M%S)"
OUT="backups"
mkdir -p "$OUT"

echo "[*] Dumping the zerqon-postgres database..."
docker compose exec -T postgres sh -c 'exec pg_dump -U "$POSTGRES_USER" "$POSTGRES_DB"' \
  | gzip > "$OUT/zerqon-db-$TS.sql.gz"
echo "  [ok] $OUT/zerqon-db-$TS.sql.gz ($(du -h "$OUT/zerqon-db-$TS.sql.gz" | cut -f1))"

if [ "$WITH_DATA" = "1" ]; then
  echo "[*] Archiving ./data (traffic blobs, task files, transcripts)..."
  tar -czf "$OUT/zerqon-data-$TS.tar.gz" data
  echo "  [ok] $OUT/zerqon-data-$TS.tar.gz ($(du -h "$OUT/zerqon-data-$TS.tar.gz" | cut -f1))"
fi

echo "[*] Rotating (keeping $KEEP per kind)..."
for prefix in zerqon-db zerqon-data; do
  ls -1t "$OUT/$prefix"-* 2>/dev/null | tail -n "+$((KEEP + 1))" | while read -r old; do
    rm -f "$old"
    echo "  [rotated] $old"
  done
done

echo "[*] Done. Back up ./keys (jwt.key, secret.key) SEPARATELY: a database"
echo "    backup without the sealing key cannot restore encrypted secrets."
