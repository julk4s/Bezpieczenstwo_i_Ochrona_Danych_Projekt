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
#  * to samo dla realmu master (panel administratora),
#  * BIOD-15: stałe konto administratora z wymaganym OTP zamiast tymczasowego „admin”,
#  * BIOD-14: weryfikacja adresu e-mail przy rejestracji,
#  * BIOD-13: wylogowanie kanałem zwrotnym (back-channel logout) dla klienta kns-web,
#  * BIOD-20: czas przechowywania zdarzeń administracyjnych (90 dni),
#  * BIOD-16: serwer SMTP z .env (gdy ustawiono KC_SMTP_HOST, np. na produkcji),
#  * BIOD-27: dziennik zdarzeń realmu master (logowania do panelu administratora),
#  * BIOD-23: po pierwszej konfiguracji konto serwisowe traci rolę admin.
#
# Tryby pracy (BIOD-23):
#  * PEŁNY – konto serwisowe ma jeszcze rolę admin (nowy wolumen albo migracja): realm master
#    (polityka haseł, brute force, dziennik zdarzeń, stałe konto administratora z OTP) i realm
#    aplikacji; na końcu konto serwisowe dostaje tylko uprawnienia do realmu aplikacji,
#  * OGRANICZONY – każde kolejne uruchomienie: tylko realm aplikacji. Zmiany w realmie master
#    wprowadza administrator w panelu (http://localhost:8181/admin, z OTP).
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

# BIOD-15: skrypt loguje się kontem serwisowym kns-automation (client credentials), a nie
# kontem administratora – konto administratora ma wymagane OTP, którego skrypt nie poda.
# Na nowym wolumenie konto serwisowe tworzy sam Keycloak (KC_BOOTSTRAP_ADMIN_CLIENT_*
# w docker-compose.yml). Na wolumenie sprzed tej zmiany skrypt loguje się jeszcze raz
# dotychczasowym kontem administratora i tworzy konto serwisowe.
login_client() {
  $K config credentials --server "$SERVER" --realm master \
    --client kns-automation --secret "$KC_AUTOMATION_SECRET" >/dev/null 2>&1 &&
    $K get realms/kierunek-na-studia --fields realm >/dev/null 2>&1   # token działa w API administratora
}
# Keycloak >= 26.8.2: token konta serwisowego musi mieć scope kc-admin-api (audience API
# administratora), inaczej API administratora odpowiada 401.
add_admin_api_scope() {  # $1 = realm, $2 = clientId, $3 = default|optional
  local cid sid kind=${3:-default}
  cid=$($K get clients -r "$1" -q "clientId=$2" --fields id --format csv --noquotes)
  sid=$($K get client-scopes -r "$1" --fields id,name --format csv --noquotes | grep ',kc-admin-api$' | cut -d, -f1 || true)
  if [ -n "$sid" ]; then
    if [ "$kind" = optional ]; then  # scope tylko na żądanie – nie trafia do tokenów logowania
      $K delete "clients/$cid/default-client-scopes/$sid" -r "$1" >/dev/null 2>&1 || true
    fi
    $K update "clients/$cid/$kind-client-scopes/$sid" -r "$1"
  fi
}
login_user() {
  local u
  for u in "$KC_ADMIN_USER" admin; do
    $K config credentials --server "$SERVER" --realm master \
      --user "$u" --password "$KC_ADMIN_PASSWORD" >/dev/null 2>&1 && return 0
  done
  return 1
}

echo "Czekam na Keycloak..."
LOGGED_IN=""
for _ in $(seq 1 100); do
  if login_client; then LOGGED_IN=client; break; fi
  if login_user; then LOGGED_IN=user; break; fi
  sleep 3
done
if [ -z "$LOGGED_IN" ]; then
  echo "Nie udało się zalogować do Keycloaka (sprawdź KC_AUTOMATION_SECRET / KC_ADMIN_PASSWORD)." >&2
  exit 1
fi

if [ "$LOGGED_IN" = user ]; then
  if [ -z "$($K get clients -r master -q clientId=kns-automation --fields id --format csv --noquotes)" ]; then
    $K create clients -r master -s clientId=kns-automation -s enabled=true -s publicClient=false \
      -s serviceAccountsEnabled=true -s standardFlowEnabled=false -s directAccessGrantsEnabled=false \
      -s "secret=$KC_AUTOMATION_SECRET" -s "name=Konfiguracja automatyczna (keycloak-init)"
    $K add-roles -r master --uusername service-account-kns-automation --rolename admin
    echo "Realm master: utworzono konto serwisowe kns-automation."
  fi
  add_admin_api_scope master kns-automation
  login_client
fi

SA=service-account-kns-automation
if [ "$LOGGED_IN" = user ] ||
   $K get-roles -r master --uusername "$SA" --effective --fields name --format csv --noquotes 2>/dev/null | grep -qx admin; then
  MODE=full
else
  MODE=limited
fi
echo "Tryb: $MODE"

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

REALMS=(kierunek-na-studia)
[ "$MODE" = full ] && REALMS+=(master)
for REALM in "${REALMS[@]}"; do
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

# BIOD-30: żaden klient realmu aplikacji nie przyjmuje loginu i hasła bezpośrednio w punkcie
# tokenów (grant_type=password). Domyślnie robił to wbudowany admin-cli – z pominięciem formularza
# logowania i limitu prób w nginx (zgadywanie haseł na wielu kontach z jednego IP).
$K get clients -r "$APP_REALM" --fields id,clientId,directAccessGrantsEnabled --format csv --noquotes |
while IFS=, read -r C_ID C_NAME C_DAG; do
  if [ "$C_DAG" = true ]; then
    $K update "clients/$C_ID" -r "$APP_REALM" -s directAccessGrantsEnabled=false
    echo "Klient $C_NAME: logowanie hasłem w punkcie tokenów wyłączone."
  fi
done
# Utwardzenie: klienci publiczni z logowaniem przez przeglądarkę (np. wbudowany „account”)
# muszą używać PKCE S256 – przechwycony kod autoryzacyjny jest bez code_verifier bezużyteczny.
$K get clients -r "$APP_REALM" --fields id,clientId,publicClient,standardFlowEnabled --format csv --noquotes |
while IFS=, read -r C_ID C_NAME C_PUBLIC C_STD; do
  [ "$C_PUBLIC" = true ] && [ "$C_STD" = true ] || continue
  if ! $K get "clients/$C_ID" -r "$APP_REALM" | grep -q '"pkce.code.challenge.method" : "S256"'; then
    $K update "clients/$C_ID" -r "$APP_REALM" -s 'attributes."pkce.code.challenge.method"=S256'
    echo "Klient $C_NAME: wymagane PKCE S256."
  fi
done
# Utwardzenie: rotacja refresh tokenów – każdy refresh token działa tylko raz, ponowne użycie
# (np. skradzionej kopii) unieważnia sesję.
$K update "realms/$APP_REALM" -s revokeRefreshToken=true -s refreshTokenMaxReuse=0
# BIOD-30: bez tokenów offline (ważnych 30 dni bez przeglądarki) – aplikacja ich nie używa.
if $K get-roles -r "$APP_REALM" --rname "default-roles-$APP_REALM" --fields name --format csv --noquotes | grep -qx offline_access; then
  $K remove-roles -r "$APP_REALM" --rname "default-roles-$APP_REALM" --rolename offline_access
  echo "Realm $APP_REALM: rola offline_access usunięta z ról domyślnych."
fi

# Backend sprawdza, czy konto nadal istnieje, żeby usunąć opinie usuniętych kont.
# Konto serwisowe klienta kns-web dostaje wyłącznie rolę odczytu realm-management/view-users.
CLIENT_UUID=$($K get clients -r "$APP_REALM" -q clientId=kns-web --fields id --format csv --noquotes)
$K update "clients/$CLIENT_UUID" -r "$APP_REALM" -s serviceAccountsEnabled=true
$K add-roles -r "$APP_REALM" --uusername service-account-kns-web --cclientid realm-management --rolename view-users
# Backend prosi o scope kc-admin-api tylko przy tokenie konta serwisowego (app.py).
add_admin_api_scope "$APP_REALM" kns-web optional
echo "Klient kns-web: konto serwisowe z rolą view-users (tylko odczyt)."

# BIOD-10 (RODO, minimalizacja danych): imię i nazwisko są opcjonalne – aplikacja podpisuje
# opinie nazwą użytkownika i nie potrzebuje tych danych. Wymagane są tylko login i e-mail
# (e-mail jest potrzebny do resetu hasła). Profil użytkownika: keycloak/init/user-profile.json.
$K update users/profile -r "$APP_REALM" -f /opt/kns-init/user-profile.json
echo "Realm $APP_REALM: imię i nazwisko opcjonalne."

# BIOD-14: konto działa dopiero po kliknięciu linku z e-maila (akcja VERIFY_EMAIL).
# BIOD-20: zdarzenia administracyjne przechowywane 90 dni (zdarzenia logowania – 30 dni).
$K update "realms/$APP_REALM" -s verifyEmail=true -s 'attributes.adminEventsExpiration=7776000'
echo "Realm $APP_REALM: weryfikacja e-mail włączona, zdarzenia administracyjne – 90 dni."

# BIOD-13: Keycloak powiadamia backend (POST /auth/backchannel-logout) o zakończeniu sesji
# użytkownika, a backend kończy wtedy jego sesję w aplikacji.
$K update "clients/$CLIENT_UUID" -r "$APP_REALM" \
  -s "attributes.\"backchannel.logout.url\"=$KNS_BACKCHANNEL_URL" \
  -s 'attributes."backchannel.logout.session.required"=true' \
  -s 'attributes."backchannel.logout.revoke.offline.tokens"=false'
echo "Klient kns-web: back-channel logout -> $KNS_BACKCHANNEL_URL"

# BIOD-16: prawdziwy serwer SMTP (produkcja). Bez KC_SMTP_HOST zostaje Mailpit z realm-kns.json.
if [ -n "${KC_SMTP_HOST:-}" ]; then
  SMTP=(-s "smtpServer.host=$KC_SMTP_HOST" -s "smtpServer.port=${KC_SMTP_PORT:-587}"
        -s "smtpServer.from=$KC_SMTP_FROM" -s "smtpServer.fromDisplayName=Kierunek na Studia"
        -s "smtpServer.starttls=${KC_SMTP_STARTTLS:-true}" -s "smtpServer.ssl=${KC_SMTP_SSL:-false}")
  if [ -n "${KC_SMTP_USER:-}" ]; then
    SMTP+=(-s smtpServer.auth=true -s "smtpServer.user=$KC_SMTP_USER" -s "smtpServer.password=$KC_SMTP_PASSWORD")
  fi
  $K update "realms/$APP_REALM" "${SMTP[@]}"
  echo "Realm $APP_REALM: serwer SMTP $KC_SMTP_HOST."
fi

if [ "$MODE" = limited ]; then
  echo "Realm master: bez zmian (tryb ograniczony – konto serwisowe nie ma uprawnień do realmu master)."
  exit 0
fi

# BIOD-27: dziennik zdarzeń realmu master – logowania do panelu administratora (także nieudane),
# konfiguracja OTP, zmiany wprowadzane przez administratorów; przechowywany 90 dni.
$K update realms/master -s eventsEnabled=true -s eventsExpiration=7776000 \
  -s adminEventsEnabled=true -s adminEventsDetailsEnabled=false -s 'attributes.adminEventsExpiration=7776000'
echo "Realm master: dziennik zdarzeń włączony (90 dni)."

# BIOD-15: stałe konto administratora o nazwie z KC_ADMIN_USER (nie domyślne „admin”)
# z wymaganym OTP (aplikacja uwierzytelniająca w telefonie). Przy pierwszym logowaniu do
# panelu Keycloak każe zeskanować kod QR; od tego momentu logowanie wymaga hasła i kodu.
ADMIN_ID=$($K get users -r master -q "username=$KC_ADMIN_USER" -q exact=true --fields id --format csv --noquotes)
if [ -z "$ADMIN_ID" ]; then
  $K create users -r master -s "username=$KC_ADMIN_USER" -s enabled=true
  $K set-password -r master --username "$KC_ADMIN_USER" --new-password "$KC_ADMIN_PASSWORD"
  $K add-roles -r master --uusername "$KC_ADMIN_USER" --rolename admin
  ADMIN_ID=$($K get users -r master -q "username=$KC_ADMIN_USER" -q exact=true --fields id --format csv --noquotes)
  echo "Realm master: utworzono stałe konto administratora $KC_ADMIN_USER."
fi
if ! $K get "users/$ADMIN_ID/credentials" -r master --fields type --format csv --noquotes | grep -qx otp; then
  $K update "users/$ADMIN_ID" -r master -s 'requiredActions=["CONFIGURE_TOTP"]'
  echo "Realm master: konto $KC_ADMIN_USER musi skonfigurować OTP przy najbliższym logowaniu."
fi

# Konta tymczasowe (utworzone przez KC_BOOTSTRAP_ADMIN_*, np. dawne „admin”) są usuwane,
# gdy istnieje już stałe konto administratora.
$K get users -r master -q q=is_temporary_admin:true --fields id,username --format csv --noquotes |
while IFS=, read -r TMP_ID TMP_NAME; do
  if [ -n "$TMP_ID" ] && [ "$TMP_ID" != "$ADMIN_ID" ]; then
    $K delete "users/$TMP_ID" -r master
    echo "Realm master: usunięto tymczasowe konto administratora $TMP_NAME."
  fi
done

# BIOD-23: konto serwisowe traci rolę admin. Zostają mu tylko uprawnienia potrzebne w trybie
# ograniczonym: zarządzanie realmem aplikacji (konfiguracja, usuwanie niepotwierdzonych kont
# – BIOD-28), odczyt dziennika zdarzeń realmu aplikacji i odczyt kont realmu master. Nie może
# zmienić realmu master ani kont administratorów, więc wyciek KC_AUTOMATION_SECRET nie daje już przejęcia panelu.
$K add-roles -r master --uusername "$SA" --cclientid kierunek-na-studia-realm \
  --rolename manage-realm --rolename manage-users --rolename manage-clients \
  --rolename view-realm --rolename view-users --rolename view-clients --rolename view-events \
  --rolename query-users --rolename query-clients --rolename query-groups
$K add-roles -r master --uusername "$SA" --cclientid master-realm --rolename view-users --rolename query-users
$K remove-roles -r master --uusername "$SA" --rolename admin
echo "Realm master: konto serwisowe kns-automation ograniczone do realmu aplikacji (bez roli admin)."
