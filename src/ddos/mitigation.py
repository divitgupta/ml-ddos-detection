"""Controlled, logged mitigation.

The synopsis asks for a *controlled, logged* mitigation step, not a live firewall
integration. So this module:
  - records every mitigation decision to a JSONL audit log,
  - in DRY-RUN mode (default) only prints the action it *would* take,
  - in ENFORCE mode builds the exact command but still requires an explicit
    opt-in and an allowlist, so a demo can never accidentally firewall a real host.

Nothing here runs a destructive command on its own.
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass, asdict
from pathlib import Path


@dataclass
class MitigationEvent:
    timestamp: float
    iso_time: str
    src_ip: str
    action: str          # MONITOR | RATE_LIMIT | BLOCK
    risk_score: int
    classification: str
    mode: str            # DRY_RUN | ENFORCE
    command: str         # the command that would run (or did)
    executed: bool


class MitigationController:
    """Decides and logs mitigation. Enforcement is opt-in and allowlisted."""

    def __init__(
        self,
        log_path: str | Path,
        mode: str = "DRY_RUN",
        enforce_allowlist: set[str] | None = None,
    ):
        self.log_path = Path(log_path)
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        self.mode = mode.upper()
        # Only these source IPs may ever be enforced against (the team's own
        # test-traffic machines). Empty by default => enforcement is a no-op.
        self.enforce_allowlist = enforce_allowlist or set()

    def _build_command(self, src_ip: str, action: str) -> str:
        if action == "BLOCK":
            return f"iptables -A INPUT -s {src_ip} -j DROP"
        if action == "RATE_LIMIT":
            return (
                f"iptables -A INPUT -s {src_ip} -m limit "
                f"--limit 25/sec --limit-burst 50 -j ACCEPT"
            )
        return "# monitor only, no rule change"

    def apply(
        self,
        src_ip: str,
        action: str,
        risk_score: int,
        classification: str,
    ) -> MitigationEvent:
        command = self._build_command(src_ip, action)
        executed = False

        if self.mode == "ENFORCE" and action in ("BLOCK", "RATE_LIMIT"):
            if src_ip in self.enforce_allowlist:
                # We still do not shell out automatically in this teaching
                # project; enforcement is left to an operator who reviews the log.
                # Flip this to subprocess.run(...) only on an authorised host.
                executed = False
            else:
                # Not allowlisted -> refuse to enforce, downgrade to dry-run.
                command = f"# refused: {src_ip} not in enforce allowlist -> " + command

        event = MitigationEvent(
            timestamp=time.time(),
            iso_time=time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime()),
            src_ip=src_ip,
            action=action,
            risk_score=risk_score,
            classification=classification,
            mode=self.mode,
            command=command,
            executed=executed,
        )
        self._write(event)
        return event

    def _write(self, event: MitigationEvent) -> None:
        with open(self.log_path, "a") as f:
            f.write(json.dumps(asdict(event)) + "\n")

    def history(self, limit: int = 100) -> list[dict]:
        if not self.log_path.exists():
            return []
        lines = self.log_path.read_text().strip().splitlines()
        out = [json.loads(line) for line in lines[-limit:] if line.strip()]
        return out
