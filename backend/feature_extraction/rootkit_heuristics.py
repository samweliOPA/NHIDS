"""Rule-based whole-system resource-anomaly evidence for rootkit detection.

This predates and complements the per-process ML+Tier-1 pipeline in
hybrid_ids.py (rootkit_features.py, an XGBoost model trained on ADFA-WD-SAA
process-tree data). That per-process model targets a SPECIFIC, well-evidenced
pattern (a network-facing service or daemon unexpectedly spawning a shell or
GUI app) — it does not look at aggregate, system-wide resource growth at all.
This module fills that gap: sustained, correlated deviation in process
count / thread count / memory usage from a slowly-adapting baseline, the
kind of broad footprint mass process-spawning malware or resource-exhaustion
attacks leave that isn't tied to any single process's parent-child context.

Historical note: an earlier version of this project fed a whole-system
resource-usage vector into a model trained on unrelated Linux syscall-trace
data (ADFA-LD) — verified to not reliably fire even on blatant anomalies
(spawning 120 extra processes, +2,400 threads, +26pp memory, a ~45% process
count jump, still classified BENIGN at 87-96% confidence). This module's
rule-based evidence (not that mismatched model) is what actually makes
whole-system anomalies detectable, mirroring dos_heuristics.py's rule-based
backstop for network floods — an explainable, deterministic check combined
with the ML signal rather than replacing it.
"""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class RootkitEvidence:
    label: str
    confidence: float
    reason: str


def classify_rootkit_evidence(current: dict, baseline: dict) -> RootkitEvidence | None:
    """current/baseline: {'proc_count': int, 'total_threads': int, 'mem_percent': float}.

    Requires at least two of (process-count spike, thread-count spike,
    memory spike) to agree before flagging anything — a single metric moving
    (e.g. the user opening one memory-heavy application) is normal; multiple
    resource dimensions jumping together at once is the pattern real
    backdoor/rootkit tooling (worker-pool spawning, process injection,
    data staging) tends to produce.
    """
    base_procs = max(float(baseline.get('proc_count', 0) or 0), 1.0)
    base_threads = max(float(baseline.get('total_threads', 0) or 0), 1.0)
    base_mem = float(baseline.get('mem_percent', 0.0) or 0.0)

    cur_procs = float(current.get('proc_count', 0) or 0)
    cur_threads = float(current.get('total_threads', 0) or 0)
    cur_mem = float(current.get('mem_percent', 0.0) or 0.0)

    proc_ratio = cur_procs / base_procs
    thread_ratio = cur_threads / base_threads
    mem_delta = cur_mem - base_mem

    proc_spike = proc_ratio >= 1.3 and (cur_procs - base_procs) >= 15
    thread_spike = thread_ratio >= 1.5
    mem_spike = mem_delta >= 15.0

    hits = int(proc_spike) + int(thread_spike) + int(mem_spike)
    if hits < 2:
        return None

    conf = min(97.0, 78.0 + hits * 6.0 + min(8.0, (proc_ratio - 1.0) * 10.0) + min(6.0, max(mem_delta, 0.0) / 5.0))

    reasons = []
    if proc_spike:
        reasons.append(f"process count +{cur_procs - base_procs:.0f} ({proc_ratio:.1f}x baseline)")
    if thread_spike:
        reasons.append(f"thread count {thread_ratio:.1f}x baseline")
    if mem_spike:
        reasons.append(f"memory +{mem_delta:.0f}pp vs baseline")
    return RootkitEvidence("Rootkit", conf, "; ".join(reasons))
