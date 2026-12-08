FROM node:22-bookworm-slim AS frontend-build

WORKDIR /workspace

COPY package.json package-lock.json ./
RUN npm ci

COPY index.html vite.config.js ./
COPY src ./src
COPY public ./public

ARG VITE_API_URL
RUN VITE_API_URL="${VITE_API_URL}" npm run build

FROM python:3.11-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

COPY backend/requirements.txt ./backend/requirements.txt
RUN python -m pip install --no-cache-dir -r backend/requirements.txt

COPY backend/*.py ./backend/
COPY backend/alembic.ini ./backend/alembic.ini
COPY backend/migrations ./backend/migrations
COPY --from=frontend-build /workspace/dist ./dist

RUN groupadd --system --gid 10001 appuser \
    && useradd --system --uid 10001 --gid appuser appuser \
    && chown -R appuser:appuser /app/backend

WORKDIR /app/backend
USER appuser

EXPOSE 10000

CMD ["sh", "-c", "exec uvicorn main:app --host 0.0.0.0 --port ${PORT:-10000}"]
