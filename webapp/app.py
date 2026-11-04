"""Monitored web service hosted on the EC2 instance.

A deliberately small Flask app. Its only job is to be a realistic target that
serves normal traffic and whose network flows we capture and classify. It also
exposes a /health endpoint for load balancers / CloudWatch and a /stats endpoint
so the dashboard can show request volume.
"""

from __future__ import annotations

import threading
import time
from collections import deque

from flask import Flask, jsonify, render_template_string

app = Flask(__name__)

_lock = threading.Lock()
_request_times: deque[float] = deque(maxlen=5000)
_start = time.time()

PAGE = """
<!doctype html>
<title>Cloud Shop (demo target)</title>
<style>
  body { font-family: system-ui, sans-serif; margin: 3rem auto; max-width: 640px; color:#0b0b0b; }
  .card { border:1px solid #e1e0d9; border-radius:12px; padding:1.5rem; }
  code { background:#f0efec; padding:2px 6px; border-radius:4px; }
</style>
<div class="card">
  <h1>Cloud Shop</h1>
  <p>A small demo web service running on AWS EC2. Its traffic is captured and
  classified by the ML-based DDoS detector.</p>
  <p>Endpoints: <code>/</code>, <code>/api/products</code>,
  <code>/health</code>, <code>/stats</code></p>
</div>
"""

PRODUCTS = [
    {"id": 1, "name": "Widget", "price": 9.99},
    {"id": 2, "name": "Gadget", "price": 19.99},
    {"id": 3, "name": "Gizmo", "price": 14.49},
]


def _record() -> None:
    with _lock:
        _request_times.append(time.time())


@app.after_request
def _count(resp):
    _record()
    return resp


@app.route("/")
def index():
    return render_template_string(PAGE)


@app.route("/api/products")
def products():
    return jsonify(PRODUCTS)


@app.route("/health")
def health():
    return jsonify({"status": "ok", "uptime_s": round(time.time() - _start, 1)})


@app.route("/stats")
def stats():
    now = time.time()
    with _lock:
        times = list(_request_times)
    last_1s = sum(1 for t in times if now - t <= 1.0)
    last_10s = sum(1 for t in times if now - t <= 10.0)
    return jsonify(
        {
            "requests_total": len(times),
            "requests_per_sec_1s": last_1s,
            "requests_per_sec_10s_avg": round(last_10s / 10.0, 2),
            "uptime_s": round(now - _start, 1),
        }
    )


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8000)
