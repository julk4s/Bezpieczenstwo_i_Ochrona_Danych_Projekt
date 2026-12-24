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
#
# Hashowanie haseł: hasła wpisuje się wyłącznie na stronach Keycloaka – ani przeglądarka
# (scrypt.js), ani backend (app.py) ich nie widzą. Keycloak 26 zapisuje w bazie tylko skrót
# Argon2id (domyślny algorytm, zalecany przez OWASP): losowa sól dla każdego hasła,
# 5 iteracji, 7 MiB pamięci, skrót 32 bajty. Algorytm można wymusić w polityce, dopisując
# np. „and hashAlgorithm(argon2)”. Po zmianie parametrów Keycloak przelicza skrót przy
# najbliższym logowaniu użytkownika.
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

# BIOD-06 (RODO, art. 17 – prawo do usunięcia danych): użytkownik może sam usunąć konto.
# Akcja „delete_account” jest uruchamiana z aplikacji (kc_action) i wymaga roli
# account/delete-account, którą dostaje każde konto przez role domyślne realmu.
APP_REALM=kierunek-na-studia
$K update authentication/required-actions/delete_account -r "$APP_REALM" -s enabled=true
$K add-roles -r "$APP_REALM" --rname "default-roles-$APP_REALM" --cclientid account --rolename delete-account
echo "Realm $APP_REALM: samodzielne usuwanie konta włączone."

# Backend sprawdza, czy konto nadal istnieje, żeby usunąć opinie usuniętych kont.
# Konto serwisowe klienta kns-web dostaje wyłącznie rolę odczytu realm-management/view-users.
CLIENT_UUID=$($K get clients -r "$APP_REALM" -q clientId=kns-web --fields id --format csv --noquotes)
$K update "clients/$CLIENT_UUID" -r "$APP_REALM" -s serviceAccountsEnabled=true
$K add-roles -r "$APP_REALM" --uusername service-account-kns-web --cclientid realm-management --rolename view-users
echo "Klient kns-web: konto serwisowe z rolą view-users (tylko odczyt)."

# BIOD-10 (RODO, minimalizacja danych): imię i nazwisko są opcjonalne – aplikacja podpisuje
# opinie nazwą użytkownika i nie potrzebuje tych danych. Wymagane są tylko login i e-mail
# (e-mail jest potrzebny do resetu hasła). Profil użytkownika: keycloak/init/user-profile.json.
$K update users/profile -r "$APP_REALM" -f /opt/kns-init/user-profile.json
echo "Realm $APP_REALM: imię i nazwisko opcjonalne."
