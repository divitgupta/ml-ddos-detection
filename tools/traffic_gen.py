"""Controlled, authorised test-traffic generator.

SAFETY / SCOPE:
  - This tool sends HTTP requests to a target you own and control (your own EC2
    demo server). It exists to exercise the detector during an authorised demo.
  - It is a load *generator*, not an attack tool: it has no spoofing, no
    amplification, no botnet behaviour, and a hard cap on rate and duration.
  - Only run it against your own server, with permission. Point it at anything
    else and you are on your own and likely breaking the law.

Modes:
  normal  -- low, human-like request rate (baseline traffic)
  surge   -- a higher but bounded rate, to trigger the detector in the demo

The demo runbook is: normal -> surge -> observe detection/alert -> mitigation.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import time
import urllib.request

# Hard safety caps so this can never be turned into something nastier.
MAX_RPS = 300          # requests per second ceiling
MAX_DURATION = 120     # seconds ceiling
MAX_WORKERS = 50


def _one_request(url: str, timeout: float = 3.0) -> bool:
    try:
        with urllib.request.urlopen(url, timeout=timeout) as resp:
            resp.read(64)
            return 200 <= resp.status < 500
    except Exception:
        return False


def _require_local_or_confirmed(url: str, assume_yes: bool) -> None:
    """Refuse non-local targets unless the operator explicitly confirms ownership."""
    host = urllib.request.urlparse(url).hostname or ""
    local = host in ("localhost", "127.0.0.1", "::1") or host.endswith(".localhost")
    if local or assume_yes:
        return
    ans = input(
        f"Target {host} is not local. Confirm you OWN and are AUTHORISED to "
        f"load-test it [type 'yes']: "
    ).strip().lower()
    if ans != "yes":
        raise SystemExit("Aborted: target not confirmed as authorised.")


def run(url: str, rps: int, duration: int, assume_yes: bool = False) -> dict:
    rps = min(max(rps, 1), MAX_RPS)
    duration = min(max(duration, 1), MAX_DURATION)
    _require_local_or_confirmed(url, assume_yes)

    print(f"[traffic] {rps} req/s for {duration}s -> {url}")
    sent = ok = 0
    deadline = time.time() + duration
    interval = 1.0 / rps

    with concurrent.futures.ThreadPoolExecutor(max_workers=MAX_WORKERS) as pool:
        futures = []
        next_tick = time.time()
        while time.time() < deadline:
            futures.append(pool.submit(_one_request, url))
            sent += 1
            next_tick += interval
            sleep = next_tick - time.time()
            if sleep > 0:
                time.sleep(sleep)
        for f in concurrent.futures.as_completed(futures):
            ok += 1 if f.result() else 0

    result = {"sent": sent, "ok": ok, "rps": rps, "duration": duration}
    print(f"[traffic] done: sent={sent} ok={ok}")
    return result


def main():
    ap = argparse.ArgumentParser(description="Controlled test-traffic generator (own servers only).")
    ap.add_argument("--url", default="http://127.0.0.1:8000/", help="target URL (your own server)")
    ap.add_argument("--mode", choices=["normal", "surge"], default="normal")
    ap.add_argument("--rps", type=int, default=None, help="override requests/sec")
    ap.add_argument("--duration", type=int, default=20, help="seconds")
    ap.add_argument("--yes", action="store_true", help="confirm non-local target is authorised")
    args = ap.parse_args()

    rps = args.rps if args.rps is not None else (10 if args.mode == "normal" else 150)
    run(args.url, rps, args.duration, assume_yes=args.yes)


if __name__ == "__main__":
    main()
