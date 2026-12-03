# Образ шлюзу. Розмір значний через PyTorch і моделі spaCy; на macOS шлюз рекомендовано запускати нативно.
FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy
RUN pip install --no-cache-dir uv
WORKDIR /app
COPY pyproject.toml uv.lock ./
RUN uv sync --frozen --no-dev --no-install-project
ARG SPACY_UK=https://github.com/explosion/spacy-models/releases/download/uk_core_news_lg-3.8.0/uk_core_news_lg-3.8.0-py3-none-any.whl
ARG SPACY_EN=https://github.com/explosion/spacy-models/releases/download/en_core_web_lg-3.8.0/en_core_web_lg-3.8.0-py3-none-any.whl
RUN uv pip install --python .venv/bin/python "$SPACY_UK" "$SPACY_EN"
COPY gateway ./gateway
COPY config ./config
COPY scripts ./scripts
COPY data/kb ./data/kb
COPY data/crm.json ./data/crm.json
EXPOSE 8080
CMD [".venv/bin/uvicorn", "gateway.app:create_app", "--factory", "--host", "0.0.0.0", "--port", "8080"]
