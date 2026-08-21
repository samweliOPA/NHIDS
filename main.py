"""NHIDS — Network & Host Intrusion Detection System"""
import sys, os, logging

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

# During a packet flood the capture/DoS threads are CPU-bound for long
# stretches. The default GIL switch interval (5ms) lets a busy background
# thread hold the interpreter long enough that the Qt main thread's event
# loop visibly stalls ("Not Responding"). Switching more often costs a bit of
# context-switch overhead but keeps the UI thread scheduled during floods.
sys.setswitchinterval(0.001)

# Give the main/GUI thread a slight OS scheduling edge over the CPU-bound
# capture/detection worker threads (which explicitly lower their own priority
# — see backend/core/thread_priority.py). Under the GIL, several always-busy
# worker threads can otherwise starve the main thread's turn for multi-second
# stretches purely from OS-scheduler contention, even though none of them
# touch the GUI directly — this and the switch-interval tweak above are what
# actually keep the window responsive during a sustained packet flood.
from backend.core.thread_priority import set_current_thread_priority, THREAD_PRIORITY_ABOVE_NORMAL
set_current_thread_priority(THREAD_PRIORITY_ABOVE_NORMAL)

# Log messages use "—" (em dash). Windows consoles default to a legacy
# codepage (cp1252/cp437), not UTF-8, so without this those bytes render as
# mangled "?"/"�" glyphs instead of the actual log text.
for _stream in (sys.stdout, sys.stderr):
    if hasattr(_stream, "reconfigure"):
        try:
            _stream.reconfigure(encoding="utf-8")
        except Exception:
            pass

logging.basicConfig(level=logging.INFO,
    format="%(asctime)s [%(name)s] %(levelname)s: %(message)s", datefmt="%H:%M:%S")

from PySide6.QtWidgets import QApplication
from PySide6.QtCore import QTimer
from PySide6.QtGui import QIcon

from frontend.components.splash import RadarSplash

def resource_path(relative_path: str) -> str:
    """Return a file path that works in source mode and PyInstaller mode."""
    base = getattr(sys, "_MEIPASS", os.path.dirname(os.path.abspath(__file__)))
    return os.path.join(base, relative_path)


def main():
    app = QApplication(sys.argv)
    app.setApplicationName("NHIDS")
    app.setWindowIcon(QIcon(resource_path("assets/nhids_logo.ico")))

    splash = RadarSplash()
    splash.show()
    splash.set_status("Initializing security engines…")
    app.processEvents()

    from frontend.views.main_window import MainWindow
    splash.set_status("Loading DoS & Rootkit detection models…")
    app.processEvents()
    window = MainWindow()
    splash.set_status("Starting real-time monitoring…")
    app.processEvents()

    # Maximized on first show — guarantees every panel is visible regardless
    # of the installing machine's screen resolution/DPI, instead of opening
    # at a fixed 1440x880 that can run off-screen or clip content on smaller
    # displays.
    QTimer.singleShot(2200, lambda: (splash.close(), window.showMaximized()))
    sys.exit(app.exec())


if __name__ == "__main__":
    main()
