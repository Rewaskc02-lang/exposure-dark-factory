FROM python:3.12-slim

WORKDIR /app
COPY server.py /app/server.py
RUN mkdir -p /data
RUN python -c "import os,secrets; fd=os.open('/app/.signing-key', os.O_WRONLY|os.O_CREAT|os.O_EXCL, 0o600); os.write(fd, secrets.token_bytes(32)); os.close(fd)"
ENV EXPOSURE_DB=/data/exposure.sqlite3
EXPOSE 8000
CMD ["python", "/app/server.py"]
