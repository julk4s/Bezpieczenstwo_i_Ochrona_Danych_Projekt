# BIOD-16: obraz backendu dla konfiguracji produkcyjnej (docker-compose.prod.yml).
# Budowany z katalogu głównego repozytorium:  docker build -f backend/Dockerfile .
# BIOD-29c: obraz bazowy przypięty skrótem (ten sam obraz przy każdym budowaniu); Dependabot
# proponuje aktualizacje skrótu.
FROM python:3.13-slim@sha256:8ecf205d1da0963036b80808e1d91b2a92c6eb305ecf9e663b5b4934e33d0f1f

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
