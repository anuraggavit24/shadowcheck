FROM python:3.11-slim

ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY detector.py transport.py world.py main.py towers.csv ./
COPY world/ ./world/

RUN useradd --create-home --uid 10001 app
USER app

CMD ["python", "main.py"]
