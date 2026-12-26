# BIOD-29b: proxy produkcyjne = oficjalny obraz nginx z aktualizacjami pakietów Alpine.
# Skan Trivy (26.12.2026) wykazał w nginx:1.30.9-alpine podatności BusyBoxa (CVE-2026-124747,
# CVE-2026-140044, CVE-2026-38754) poprawione już w repozytorium Alpine, ale nie w obrazie.
FROM nginx:1.30.9-alpine
RUN apk upgrade --no-cache
