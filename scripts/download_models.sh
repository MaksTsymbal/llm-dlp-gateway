#!/usr/bin/env bash
# Завантаження моделей і образів (~9 ГБ разом). Запускати лише за стабільного інтернету.
set -euo pipefail
cd "$(dirname "$0")/.."

echo "1/4 Мовна модель для Ollama (~4,7 ГБ)"
ollama pull qwen2.5:7b

echo "2/4 Моделі spaCy для NER (~1 ГБ)"
uv pip install --python .venv/bin/python \
  https://github.com/explosion/spacy-models/releases/download/uk_core_news_lg-3.8.0/uk_core_news_lg-3.8.0-py3-none-any.whl \
  https://github.com/explosion/spacy-models/releases/download/en_core_web_lg-3.8.0/en_core_web_lg-3.8.0-py3-none-any.whl

echo "3/4 Класифікатор prompt injection і модель ембедингів (~1,2 ГБ)"
.venv/bin/python - <<'PY'
from huggingface_hub import snapshot_download
snapshot_download("protectai/deberta-v3-base-prompt-injection-v2",
                  allow_patterns=["*.json", "model.safetensors", "spm.model", "*.txt"])
snapshot_download("intfloat/multilingual-e5-small",
                  allow_patterns=["*.json", "model.safetensors", "sentencepiece.bpe.model", "1_Pooling/*", "*.txt"])
PY

echo "4/4 Образи Docker (~2,5 ГБ)"
docker compose pull qdrant postgres elasticsearch kibana prometheus grafana
