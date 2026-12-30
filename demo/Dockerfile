FROM python:3.12-slim

WORKDIR /app

COPY pyproject.toml README.md ./
COPY src ./src
COPY demo ./demo

RUN pip install --no-cache-dir ".[fastapi]" uvicorn

RUN mkdir -p /app/data && chown -R nobody:nogroup /app/data

EXPOSE 8000

CMD ["uvicorn", "demo.app:app", "--host", "0.0.0.0", "--port", "8000", "--proxy-headers", "--forwarded-allow-ips", "*"]
