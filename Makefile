# Convenience targets. Works with a local .venv (make install) OR, when there is
# no venv (e.g. GitHub Codespaces, where deps are installed globally), the system
# python — detected automatically.
ifneq ($(wildcard .venv/bin/python),)
  PY := .venv/bin/python
  PIP := .venv/bin/pip
  STREAMLIT := .venv/bin/streamlit
else
  PY := python
  PIP := pip
  STREAMLIT := python -m streamlit
endif
export PYTHONPATH := src

.PHONY: help install train evaluate dashboard webapp traffic test clean

help:
	@echo "make install    - create venv and install requirements"
	@echo "make train      - train RF / XGBoost / Isolation Forest + baseline"
	@echo "make evaluate   - evaluate on the held-out test set -> artifacts/metrics.json"
	@echo "make dashboard  - launch the web dashboard (Flask + Chart.js) on :8501"
	@echo "make dashboard-streamlit - launch the legacy Streamlit dashboard"
	@echo "make webapp     - run the demo web service (port 8000)"
	@echo "make traffic    - send normal test traffic to the local web service"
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

dashboard:
	$(PY) webdash/app.py

dashboard-streamlit:
	$(STREAMLIT) run dashboard/app.py

webapp:
	$(PY) webapp/app.py

traffic:
	$(PY) tools/traffic_gen.py --url http://127.0.0.1:8000/ --mode normal --duration 20

test:
	$(PY) -m pytest -q

clean:
	rm -f artifacts/*.joblib artifacts/*.json artifacts/*.jsonl
	find . -name __pycache__ -type d -prune -exec rm -rf {} +
