# BIOD-16: obraz backendu dla konfiguracji produkcyjnej (docker-compose.prod.yml).
# Budowany z katalogu głównego repozytorium:  docker build -f backend/Dockerfile .
# BIOD-29c: obraz bazowy przypięty skrótem (ten sam obraz przy każdym budowaniu); Dependabot
# proponuje aktualizacje skrótu.
FROM python:3.15-slim@sha256:0f67aa500f18586fe4e9bb124c4431661e28e5254fddab76027fc8b8fc751b8a

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app

# BIOD-29c: instalacja z pliku blokady ze skrótami SHA-256 – podmieniony pakiet w PyPI lub po drodze
# nie zostanie zainstalowany (pip przerywa przy niezgodności skrótu).
COPY backend/requirements.lock backend/requirements.lock
RUN pip install --no-cache-dir --require-hashes -r backend/requirements.lock

# Tylko pliki potrzebne do działania: backend i publiczne pliki strony (bez .env, keycloak/, .git)
COPY backend/app.py backend/opinions.py backend/
COPY *.html *.css *.js *.svg dane_studenci.json ./
COPY fonts/ fonts/

# Bez uprawnień administratora; zapisywalny jest tylko katalog z bazą opinii
RUN useradd --system --uid 10001 kns && mkdir -p backend/data && chown kns backend/data
USER kns

EXPOSE 8000
CMD ["python", "backend/app.py"]
