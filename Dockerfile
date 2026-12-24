FROM python:3.12-slim

ARG SIMULATE_UNHEALTHY=0
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PORT=8080 \
    EVAL_BASE_PATH=/demo-app \
    EVAL_DATA_DIR=/data \
    EVAL_COOKIE_SECURE=1 \
    SIMULATE_UNHEALTHY=${SIMULATE_UNHEALTHY}

RUN groupadd -g 1000 evalapp && useradd -u 1000 -g 1000 -m -s /usr/sbin/nologin evalapp && \
    mkdir -p /app /data && chown -R 1000:1000 /app /data

WORKDIR /app
COPY app.py /app/app.py

USER 1000:1000
EXPOSE 8080

CMD ["python3", "/app/app.py"]
