FROM python:3.11-slim

ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
WORKDIR /app

# Python packages are bundled in wheels/ because Condense build/app containers cannot reach pypi.org
COPY requirements.txt .
COPY wheels/ ./wheels/
RUN pip install --no-cache-dir --no-index --find-links=./wheels -r requirements.txt

COPY detector.py transport.py world.py main.py towers.csv ./
COPY world/ ./world/

RUN useradd --create-home --uid 10001 app
USER app

CMD ["python", "main.py"]
