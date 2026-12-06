"""Metrics must add up across gunicorn workers (prometheus_client multiprocess mode)."""
import os
import subprocess
import sys
import textwrap

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))

SCRIPT = textwrap.dedent(
    """
    import os
    from app.metrics import SECURITY_EVENTS, _registry
    from prometheus_client import generate_latest

    # Two "workers": the parent and a forked child each record one event.
    pid = os.fork()
    SECURITY_EVENTS.labels(event_type="SQL_INJECTION", severity="HIGH").inc()
    if pid == 0:
        os._exit(0)
    os.waitpid(pid, 0)
    print(generate_latest(_registry()).decode())
    """
)


def test_counters_are_summed_across_worker_processes(tmp_path):
    env = {**os.environ, "PROMETHEUS_MULTIPROC_DIR": str(tmp_path / "prom"), "PYTHONPATH": ROOT}
    out = subprocess.run(  # nosec B603 - fixed interpreter and script, test only
        [sys.executable, "-c", SCRIPT], env=env, cwd=ROOT, capture_output=True, text=True, timeout=60, check=True
    ).stdout
    line = next(ln for ln in out.splitlines()
                if ln.startswith("sentinelstack_security_events_total{") and "SQL_INJECTION" in ln)
    assert float(line.rsplit(" ", 1)[1]) == 2.0
