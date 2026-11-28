#!/bin/bash
# Konfiguracja bezpieczeństwa Keycloaka, uruchamiana przy każdym `docker compose up`
# (usługa keycloak-init). Działa także dla istniejących realmów – import z realm-kns.json
# wykonuje się tylko przy pierwszym starcie, a ten skrypt za każdym razem.
#
#  * polityka haseł: min. 12 znaków, maks. 128, różne od loginu i e-maila, bez powtórzeń
#    3 ostatnich haseł, bez haseł z listy popularnych/wyciekłych (passwordBlacklist),
#  * wykrywanie brute force: po 5 nieudanych próbach konto jest czasowo blokowane
#    (60 s, potem coraz dłużej, maks. 15 min); blokada tymczasowa, a nie stała,
#    żeby atakujący nie mógł trwale zablokować cudzego konta,
#  * to samo dla realmu master (panel administratora).
set -euo pipefail

K=/opt/keycloak/bin/kcadm.sh
SERVER=http://keycloak:8080

echo "Czekam na Keycloak..."
for _ in $(seq 1 100); do
  if $K config credentials --server "$SERVER" --realm master \
       --user "$KC_ADMIN_USER" --password "$KC_ADMIN_PASSWORD" >/dev/null 2>&1; then
    break
  fi
  sleep 3
done

POLICY="length(12) and maxLength(128) and notUsername and notEmail and passwordHistory(3) and passwordBlacklist(kns-common-passwords.txt)"
BRUTE_FORCE=(
  -s bruteForceProtected=true
  -s permanentLockout=false
  -s failureFactor=5
  -s waitIncrementSeconds=60
  -s maxFailureWaitSeconds=900
  -s minimumQuickLoginWaitSeconds=60
  -s quickLoginCheckMilliSeconds=1000
  -s maxDeltaTimeSeconds=43200
)

for REALM in kierunek-na-studia master; do
  $K update "realms/$REALM" -s "passwordPolicy=$POLICY" "${BRUTE_FORCE[@]}"
  echo "Realm $REALM: polityka haseł i ochrona przed brute force ustawione."
done
