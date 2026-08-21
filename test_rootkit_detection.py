"""
NHIDS Rootkit Detection Test Simulator (whole-system resource path)
====================================================================
NHIDS detects rootkit/backdoor activity via TWO independent paths:
  1. Per-process Tier-1 signature + ML (XGBoost trained on ADFA-WD-SAA
     process-tree data): a network-facing service or daemon unexpectedly
     spawning a shell (cmd.exe/powershell.exe/...) or a GUI app is flagged
     immediately, deterministically, per-process. This is DETERMINISTIC and
     the recommended way to test detection end-to-end — e.g. from a Python
     shell: `subprocess.Popen(["cmd.exe"], stdin=subprocess.PIPE, ...)` and
     watch the Alerts tab (needs the child to stay alive ~10-15s for the
     confirmation gate; plain `cmd /c timeout ...` exits instantly without a
     real console, so hold a persistent shell open instead).
  2. Whole-system resource-anomaly evidence (this script): sustained,
     correlated deviation in process count / thread count / memory from a
     slowly-adapting baseline — catches mass process-spawning malware that
     doesn't hinge on any single process's parent-child identity.

This script drives path #2: it's the host-side equivalent of hping3 for
resource growth rather than network packets — spawning many worker
processes/threads and holding memory, so you can watch NHIDS's Host Monitor
and Alerts tabs respond in real time.

Usage (run this ALONGSIDE the running NHIDS app):
    python test_rootkit_detection.py
    python test_rootkit_detection.py --workers 250 --threads-per-worker 25 --duration 120
    python test_rootkit_detection.py --workers 40 --threads-per-worker 10 --mem-mb 15

IMPORTANT: unlike hping3 -> DoS, this specific path is probabilistic, not
deterministic (path #1 above is deterministic). NHIDS needs 3 CONSECUTIVE
anomalous scans (~10-15s) before it alerts — this is an intentional
false-positive gate, the same kind hping3 has to push through on the network
side. If nothing alerts, increase --workers / --threads-per-worker / --mem-mb
and try again; your machine's baseline load affects how big a jump is needed.

Everything this script spawns is inert (idle threads + held memory, no real
work) and is cleanly terminated on exit or Ctrl+C.
"""
import argparse
import multiprocessing
import time


def _worker(threads_per_worker: int, mem_mb: int, duration: int):
    """One synthetic 'suspicious' process: many idle threads + held memory."""
    import threading

    stop = threading.Event()

    def idle():
        while not stop.is_set():
            time.sleep(0.5)

    threads = [threading.Thread(target=idle, daemon=True) for _ in range(threads_per_worker)]
    for t in threads:
        t.start()

    # Hold memory so it shows up in the host's memory-usage metrics (a plain
    # bytearray keeps the pages resident instead of being optimized away).
    ballast = bytearray(mem_mb * 1024 * 1024)
    ballast[0] = 1

    time.sleep(duration)
    stop.set()


def main():
    ap = argparse.ArgumentParser(description="NHIDS rootkit-detection test simulator")
    ap.add_argument("--workers", type=int, default=150,
                    help="number of synthetic processes to spawn (default: 150)")
    ap.add_argument("--threads-per-worker", type=int, default=20,
                    help="idle threads per synthetic process (default: 20)")
    ap.add_argument("--mem-mb", type=int, default=20,
                    help="memory (MB) each synthetic process holds (default: 20)")
    ap.add_argument("--duration", type=int, default=90,
                    help="seconds to sustain the anomaly (default: 90)")
    args = ap.parse_args()

    total_threads = args.workers * args.threads_per_worker
    total_mem_gb = args.workers * args.mem_mb / 1024

    print(f"[SIM] Spawning {args.workers} synthetic processes "
          f"({args.threads_per_worker} threads + {args.mem_mb}MB each)")
    print(f"[SIM] Aggregate footprint: +{args.workers} processes, "
          f"+{total_threads} threads, ~{total_mem_gb:.1f}GB memory")
    print(f"[SIM] Sustaining for {args.duration}s -- watch NHIDS's Host Monitor tab "
          f"(CPU / Memory / Processes) and Alerts tab now.")
    print(f"[SIM] NHIDS needs 3 consecutive anomalous scans (~10-15s) before it alerts.")
    print(f"[SIM] Press Ctrl+C to stop early and clean up.\n")

    procs = []
    try:
        for i in range(args.workers):
            p = multiprocessing.Process(
                target=_worker, args=(args.threads_per_worker, args.mem_mb, args.duration + 5),
                daemon=True)
            p.start()
            procs.append(p)
            if (i + 1) % 20 == 0:
                print(f"[SIM]   {i + 1}/{args.workers} spawned...")
        print(f"\n[SIM] All {args.workers} processes running. Waiting {args.duration}s...")
        time.sleep(args.duration)
    except KeyboardInterrupt:
        print("\n[SIM] Stopping early...")
    finally:
        print("[SIM] Cleaning up synthetic processes...")
        for p in procs:
            p.terminate()
        for p in procs:
            p.join(timeout=3)
        print("[SIM] Done. Host state should return to baseline within a few seconds.")


if __name__ == "__main__":
    main()
