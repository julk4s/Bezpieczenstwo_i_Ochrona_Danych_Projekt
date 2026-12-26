#!/bin/bash
# BIOD-28 (RODO art. 5 ust. 1 lit. c i e): usuwanie kont, których adres e-mail nigdy nie został
# potwierdzony. Od BIOD-14 hasło ustawia się dopiero po kliknięciu linku z e-maila, więc konto bez
# potwierdzonego adresu i bez hasła to konto założone na adres, którego właściciel go nie potwierdził
# (np. cudzy). Usuwane po UNVERIFIED_MAX_DAYS dniach (domyślnie 7). Konta z hasłem (sprzed włączenia
# weryfikacji) zostają – przy najbliższym logowaniu Keycloak poprosi o potwierdzenie adresu.
# Uruchamiane co CLEANUP_INTERVAL sekund (usługa keycloak-cleanup w docker-compose.yml).
set -uo pipefail

K=/opt/keycloak/bin/kcadm.sh
SERVER=http://keycloak:8080
REALM=kierunek-na-studia
MAX_DAYS=${UNVERIFIED_MAX_DAYS:-7}
INTERVAL=${CLEANUP_INTERVAL:-21600}

cleanup() {
  $K config credentials --server "$SERVER" --realm master \
    --client kns-automation --secret "$KC_AUTOMATION_SECRET" >/dev/null 2>&1 || { echo "Brak logowania do Keycloaka"; return 1; }
  local limit=$(( ($(date +%s) - MAX_DAYS * 86400) * 1000 )) removed=0 first=0
  while :; do
    local page
    page=$($K get users -r "$REALM" -q emailVerified=false -q briefRepresentation=true \
             -q first=$first -q max=100 --fields id,username,createdTimestamp --format csv --noquotes) || return 1
    [ -z "$page" ] && break
    while IFS=, read -r id username created; do
      [ -z "$id" ] && continue
      case "$username" in service-account-*) continue ;; esac
      [ "${created:-0}" -ge "$limit" ] && continue
      if $K get "users/$id/credentials" -r "$REALM" --fields type --format csv --noquotes | grep -qx password; then
        continue
      fi
      $K delete "users/$id" -r "$REALM" && removed=$((removed + 1)) && echo "Usunięto niepotwierdzone konto $username"
    done <<< "$page"
    first=$((first + 100))
  done
  echo "Niepotwierdzone konta starsze niż $MAX_DAYS dni: usunięto $removed."
}

sleep "${CLEANUP_DELAY:-60}"   # Keycloak musi wystartować
while :; do
  cleanup || true
  [ "${CLEANUP_ONCE:-}" = 1 ] && exit 0   # jeden przebieg (testy, ręczne uruchomienie)
  sleep "$INTERVAL"
done
