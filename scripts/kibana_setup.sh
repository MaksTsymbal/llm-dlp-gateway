#!/usr/bin/env bash
# Створення представлення даних (data view) для подій безпеки в Kibana.
set -euo pipefail
curl -s -X POST "${KIBANA_URL:-http://localhost:5601}/api/data_views/data_view" \
  -H 'kbn-xsrf: true' -H 'Content-Type: application/json' \
  -d '{"data_view":{"title":"llm-guard-events*","name":"LLM Guard – події безпеки","timeFieldName":"@timestamp"}}'
echo
