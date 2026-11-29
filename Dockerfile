FROM python:3.12-slim

# distro tools: openssl for tls, dig/hexdump for testssl, unzip for the binaries
RUN apt-get update && apt-get install -y --no-install-recommends \
        openssl bind9-dnsutils bsdmainutils curl ca-certificates unzip \
        git jq && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt && python3 -m venv /app/.venv-tools \
    && /app/.venv-tools/bin/pip install --no-cache-dir wapiti3

COPY . .
RUN python3 bin/fetch-tools.py && chmod +x bin/*.py bin/dig bin/hexdump

ENV PYTHONUNBUFFERED=1
ENTRYPOINT ["python3", "audit.py"]
CMD ["tools"]
