# syntax=docker/dockerfile:1
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app

# Dépendances d'exécution uniquement (pytest exclu) : image plus petite, moins de surface d'attaque.
COPY requirements.txt ./
RUN grep -vi '^pytest' requirements.txt > /tmp/requirements.runtime.txt \
 && pip install -r /tmp/requirements.runtime.txt \
 && rm /tmp/requirements.runtime.txt

COPY pyhunter ./pyhunter
COPY rules ./rules
COPY tools ./tools

# Utilisateur non privilégié. Volumes : /data (entrées, lecture seule), /out (rapports), /cache (cache CTI).
RUN useradd --uid 10001 --user-group --no-create-home --shell /usr/sbin/nologin pyhunter \
 && mkdir -p /data /out /cache \
 && chown pyhunter:pyhunter /out /cache
USER 10001:10001

EXPOSE 8765
ENTRYPOINT ["python", "-m", "pyhunter"]
CMD ["--help"]
