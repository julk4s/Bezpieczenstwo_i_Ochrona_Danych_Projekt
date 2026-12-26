# BIOD-16: obraz backendu dla konfiguracji produkcyjnej (docker-compose.prod.yml).
# Budowany z katalogu głównego repozytorium:  docker build -f backend/Dockerfile .
FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app

COPY backend/requirements.txt backend/requirements.txt
RUN pip install --no-cache-dir -r backend/requirements.txt

# Tylko pliki potrzebne do działania: backend i publiczne pliki strony (bez .env, keycloak/, .git)
COPY backend/app.py backend/opinions.py backend/
COPY *.html *.css *.js *.svg dane_studenci.json ./
COPY fonts/ fonts/

# Bez uprawnień administratora; zapisywalny jest tylko katalog z bazą opinii
RUN useradd --system --uid 10001 kns && mkdir -p backend/data && chown kns backend/data
USER kns

EXPOSE 8000
CMD ["python", "backend/app.py"]
