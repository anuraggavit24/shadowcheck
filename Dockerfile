# Root Dockerfile so Condense can build the detector from the repo root.
FROM python:3.11-slim

ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
WORKDIR /app

# Python packages are bundled because Condense containers cannot reach pypi.org
COPY transforms/detector/requirements.txt .
COPY transforms/detector/wheels/ ./wheels/
RUN pip install --no-cache-dir --no-index --find-links=./wheels -r requirements.txt

COPY transforms/detector/detector.py transforms/detector/transport.py transforms/detector/world.py transforms/detector/main.py transforms/detector/towers.csv ./
COPY transforms/detector/world/ ./world/

RUN useradd --create-home --uid 10001 app
USER app

CMD ["python", "main.py"]
