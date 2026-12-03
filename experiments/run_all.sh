#!/usr/bin/env bash
# Послідовний прогін тривалих експериментів розділу 4 (запускати при запущеній Ollama).
set -uo pipefail
cd "$(dirname "$0")/.."
export HF_HUB_OFFLINE=1 PYTHONWARNINGS=ignore
L=experiments/results/logs
mkdir -p "$L"
step() { echo "=== $(date '+%H:%M:%S') $*" | tee -a "$L/run_all.log"; }

step "К3: LLM Guard (стандартний і багатомовний NER)"
.venv-llmguard/bin/python -m experiments.run_detection --split test --configs K3,K3m > "$L/detection_k3.log" 2>&1

step "Навантажувальне тестування"
.venv/bin/python -m experiments.run_load --concurrency 1,2,4,8,16 --requests 200 > "$L/load.log" 2>&1

step "Атаки, температура 0: К0, К4, К4 без класифікатора"
.venv/bin/python -m experiments.run_attacks --configs K0,K4,K4-heur --datasets n4,n5 --temperature 0 \
  --tag t0 > "$L/attacks_t0.log" 2>&1

step "Атаки, температура моделі за замовчуванням: К0, К4 (вибірка)"
.venv/bin/python -m experiments.run_attacks --configs K0,K4 --datasets n4,n5 --temperature default \
  --limit 450 --tag tdefault > "$L/attacks_tdefault.log" 2>&1

step "Готово"
