"""Windows OS thread-priority helper.

The DoS/rootkit detection loops and the packet-capture thread are CPU-bound
and numerous. Under CPython's GIL, several such threads competing for CPU
time can starve the Qt main thread's turn for multi-second stretches even
though none of them touch the GUI directly — the OS scheduler and the GIL
don't guarantee the main thread gets picked promptly just because it *wants*
to run; with several always-runnable worker threads it can lose that race
repeatedly (GIL convoy/starvation), which is what actually produces the
"Not Responding" freeze during a sustained packet flood.

Nudging worker threads one notch below normal priority lets Windows prefer
the main thread whenever both are runnable, which fixes wall-clock UI
responsiveness under load without reducing detection throughput.
"""
import sys, logging

logger = logging.getLogger("thread_priority")

THREAD_PRIORITY_LOWEST = -2
THREAD_PRIORITY_BELOW_NORMAL = -1
THREAD_PRIORITY_NORMAL = 0
THREAD_PRIORITY_ABOVE_NORMAL = 1
THREAD_PRIORITY_HIGHEST = 2


def set_current_thread_priority(level: int) -> None:
    """Best-effort priority change for the calling OS thread.

    No-op (and never raises) on non-Windows platforms or if the underlying
    call fails for any reason — this is a scheduling hint, not something
    correctness should ever depend on.
    """
    if sys.platform != "win32":
        return
    try:
        import ctypes
        kernel32 = ctypes.windll.kernel32
        kernel32.SetThreadPriority(kernel32.GetCurrentThread(), level)
    except Exception as e:
        logger.debug("Could not set thread priority: %s", e)
