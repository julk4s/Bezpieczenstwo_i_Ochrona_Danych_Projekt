#!/bin/sh
# BIOD-32: kopia zapasowa produkcji uruchamiana z harmonogramu (cron) na serwerze, np. codziennie o 3:15
# i z cotygodniowym testem odtwarzania (wymaga klucza prywatnego, więc test robi się poza serwerem):
#
#   15 3 * * *  /srv/kns/deploy/backup-prod.sh >> /var/log/kns-backup.log 2>&1
#
# Zawiera bazę opinii (z kontenera backendu – wolumen backend-data) i zrzut PostgreSQL Keycloaka.
# Szyfrowanie kluczem publicznym BACKUP_PUBLIC_KEY (BIOD-33) – na serwerze nie ma klucza prywatnego.
# Kopie z BACKUP_DIR przenoś także poza serwer (np. rsync/rclone do innej lokalizacji).
# Wymagania na serwerze: python3 z pakietem cryptography, docker compose.
set -eu
cd "$(dirname "$0")/.."
: "${BACKUP_PUBLIC_KEY:=/etc/kns/kns-backup-public.pem}"
: "${BACKUP_DIR:=/var/backups/kns}"
export BACKUP_PUBLIC_KEY
DC="docker compose -f docker-compose.prod.yml --env-file .env.prod"
PG=$($DC ps -q postgres)
APP=$($DC ps -q backend)
[ -n "$PG" ] && [ -n "$APP" ] || { echo "$(date -Is) Kontenery postgres/backend nie działają – kopia NIE powstała." >&2; exit 1; }
python3 deploy/backup.py kopia --pg-container "$PG" --sqlite-container "$APP" --katalog "$BACKUP_DIR" --zachowaj "${BACKUP_KEEP:-14}"
