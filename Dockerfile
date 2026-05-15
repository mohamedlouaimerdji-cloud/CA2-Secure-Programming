FROM python:3.12-slim

# Non-root user — don't run as root inside the container
RUN groupadd -r app && useradd -r -g app -d /app -s /sbin/nologin app

WORKDIR /app

COPY --chown=app:app vuln-demo/vuln-demo/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY --chown=app:app vuln-demo/vuln-demo/ .

USER app

EXPOSE 5050

HEALTHCHECK --interval=15s --timeout=3s \
    CMD python3 -c "import urllib.request; urllib.request.urlopen('http://localhost:5050')"

CMD ["python", "app.py"]