FROM python:3.12-slim

WORKDIR /app
COPY server.py /app/server.py
RUN mkdir -p /data
ENV EXPOSURE_DB=/data/exposure.sqlite3
EXPOSE 8000
CMD ["python", "/app/server.py"]
