# Czarna lista haseł Keycloaka

`kns-common-passwords.txt` jest używany przez politykę haseł realmu `kierunek-na-studia`:
`passwordBlacklist(kns-common-passwords.txt)`. Keycloak odrzuca każde hasło z tej listy (bez względu na wielkość liter) przy rejestracji, zmianie i resecie hasła.

Lista zawiera tylko hasła o długości 12–128 znaków (krótszych i tak nie dopuszcza polityka `length(12)`), zapisane małymi literami, bez duplikatów. Źródła ([SecLists](https://github.com/danielmiessler/SecLists), licencja MIT):

- `Passwords/Common-Credentials/xato-net-10-million-passwords-1000000.txt`
- `Passwords/Common-Credentials/100k-most-used-passwords-NCSC.txt` (brytyjskie NCSC, hasła z wycieków)
- `Passwords/Common-Credentials/Language-Specific/Polish-common-password-list.txt`

Do tego kilkadziesiąt haseł związanych z nazwą strony (np. `kieruneknastudia`).

Keycloak wczytuje plik z katalogu `/opt/keycloak/data/password-blacklists/` (montowany w `docker-compose.yml`).
