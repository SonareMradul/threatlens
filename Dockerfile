FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 \
    THREATLENS_DB=/data/threatlens.db THREATLENS_MODEL=/data/model.joblib

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .
RUN useradd -m -u 10001 appuser && mkdir -p /data && chown -R appuser /app /data
USER appuser
VOLUME /data
EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=40s \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/api/health')"

# Trains the model on first start if none exists in the /data volume, then serves the API.
CMD ["sh", "-c", "[ -f \"$THREATLENS_MODEL\" ] || python train.py; exec uvicorn app:app --host 0.0.0.0 --port 8000"]
