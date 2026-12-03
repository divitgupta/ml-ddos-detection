# Convenience targets. Works with a local .venv (make install) OR, when there is
# no venv (e.g. GitHub Codespaces, where deps are installed globally), the system
# python — detected automatically.
ifneq ($(wildcard .venv/bin/python),)
  PY := .venv/bin/python
  PIP := .venv/bin/pip
else
  PY := python
  PIP := pip
endif
export PYTHONPATH := src

.PHONY: help install train evaluate datasets train-all train-cv benchmark field-check dashboard test clean

help:
	@echo "make install    - create venv and install requirements"
	@echo "make datasets   - profile every dataset in data/raw/"
	@echo "make train-all  - train + benchmark the 10 models, ensemble and attack-type model"
	@echo "make train-cv   - same, with 5-fold CV for model selection (does not change active models)"
	@echo "make benchmark  - print the benchmark of the active models"
	@echo "make field-check - score the active models on the bundled packet captures"
	@echo "make train      - (legacy v1) train RF / XGBoost / Isolation Forest + baseline"
	@echo "make evaluate   - (legacy v1) evaluate -> artifacts/metrics.json"
	@echo "make dashboard  - launch the web dashboard (Flask + Chart.js) on :8501"
	@echo "make test       - run unit tests"
	@echo "make clean      - remove artifacts and caches"

install:
	python3 -m venv .venv
	$(PIP) install --upgrade pip
	$(PIP) install -r requirements.txt

train:
	$(PY) -m ddos.train

evaluate:
	$(PY) -m ddos.evaluate

datasets:
	$(PY) -m ddos.dataset_loader

train-all:
	$(PY) -m ddos.model_trainer

train-cv:
	$(PY) -m ddos.model_trainer --method cv5 --no-activate

benchmark:
	$(PY) -m ddos.model_trainer --report

field-check:
	$(PY) -m ddos.field_eval

dashboard:
	$(PY) webdash/app.py

test:
	$(PY) -m pytest -q

clean:
	rm -f artifacts/*.joblib artifacts/*.json artifacts/*.jsonl
	rm -rf artifacts/models artifacts/runs
	find . -name __pycache__ -type d -prune -exec rm -rf {} +
