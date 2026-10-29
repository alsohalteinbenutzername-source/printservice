FROM python:3.13-slim-bookworm

ENV APP_DATA_DIR=/data \
    HOME=/tmp \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

COPY requirements.txt .
RUN python -m pip install --no-cache-dir -r requirements.txt

COPY --chown=10001:10001 main.py auth_storage.py scheduled_prints.py security.py test.py ui.py ./
RUN mkdir -p /data && chown 10001:10001 /data

USER 10001:10001

EXPOSE 8081

CMD ["python", "main.py"]
