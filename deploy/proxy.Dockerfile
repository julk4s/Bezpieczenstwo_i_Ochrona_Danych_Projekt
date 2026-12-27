# BIOD-29b: proxy produkcyjne = oficjalny obraz nginx z aktualizacjami pakietów Alpine.
# Skan Trivy (26.12.2026) wykazał w nginx:1.30.9-alpine podatności BusyBoxa (CVE-2026-124747,
# CVE-2026-140044, CVE-2026-38754) poprawione już w repozytorium Alpine, ale nie w obrazie.
# BIOD-31: obraz przypięty skrótem; Dependabot (wpis docker dla /deploy) proponuje aktualizacje.
FROM nginx:1.30.9-alpine@sha256:83cc137be6094da4a311e2882a048eb15d463ff06250f4c05dd611d27468bdce
RUN apk upgrade --no-cache
