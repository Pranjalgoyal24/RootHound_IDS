"""Optional standalone CLI live process monitor for RootHound IDS 2.0."""

from __future__ import annotations

import time

from agent.process_scanner import scan_suspicious_processes


def monitor_processes(interval: int = 5, iterations: int | None = None) -> None:
    """Continuously poll running processes using contextual detection rules."""
    seen: set[tuple[int, str]] = set()
    count = 0

    while iterations is None or count < iterations:
        scan_result = scan_suspicious_processes()
        for proc in scan_result["suspicious_processes"]:
            identifier = (proc["pid"], proc["name"])
            if identifier not in seen:
                seen.add(identifier)
                print(
                    f"[{proc['severity']}] {proc['name']} (PID: {proc['pid']}) — "
                    f"{proc.get('exe_path') or 'Path unavailable'} | {proc['explanation']}"
                )
        count += 1
        if iterations is None or count < iterations:
            time.sleep(interval)


if __name__ == "__main__":  # pragma: no cover
    monitor_processes()
