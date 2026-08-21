"""Alert Engine — converts ML predictions into severity-classified alerts"""
import uuid, time, logging
from datetime import datetime
from PySide6.QtCore import QObject, Signal

from backend.database.db import (insert_alert, insert_detection, get_stats,
                                  get_alerts, acknowledge_alert, acknowledge_all,
                                  clear_alerts, clear_detections, reset_all)

logger = logging.getLogger("alert_engine")

DOS_ATTACK_TYPES = {
    1: "DoS — SYN Flood",
    2: "DoS — UDP Flood",
    3: "DoS — HTTP Flood",
    4: "DoS — ICMP Flood",
    5: "DoS — Slowloris",
    6: "DoS — DNS Amplification",
}

def _severity(conf: float) -> str:
    if conf >= 90: return "CRITICAL"
    if conf >= 75: return "HIGH"
    if conf >= 60: return "MEDIUM"
    return "LOW"

class AlertEngine(QObject):
    alert_created = Signal(dict)

    def __init__(self):
        super().__init__()
        self._recent: list = []
        self.dos_threshold = 80.0
        self.rootkit_threshold = 85.0

    def process_dos(self, label: str, confidence: float,
                    src_ip: str, dst_ip: str, protocol: str):
        if label is None or label == 'BENIGN' or confidence < self.dos_threshold:
            return None
        sev = _severity(confidence)
        det_id = "DET-" + uuid.uuid4().hex[:8].upper()
        alt_id = "ALT-" + uuid.uuid4().hex[:8].upper()
        ts = datetime.now().strftime("%H:%M:%S")

        det = dict(detection_id=det_id, timestamp=ts, attack_type=label,
                   detection_type="DoS", confidence=round(confidence,1),
                   source_ip=src_ip, dest_ip=dst_ip, protocol=protocol,
                   model="Random Forest", severity=sev)
        insert_detection(det)

        alert = {**det, "alert_id": alt_id, "acknowledged": 0}
        insert_alert(alert)
        self._recent.insert(0, alert)
        if len(self._recent) > 500:
            self._recent.pop()
        self.alert_created.emit(alert)
        logger.info("[DoS] %s conf=%.1f%% sev=%s src=%s", label, confidence, sev, src_ip)
        return alert

    def process_rootkit(self, label: str, confidence: float,
                        src_ip: str = "localhost", dst_ip: str = "localhost",
                        protocol: str = "syscall"):
        if label is None or label == 'BENIGN' or confidence < self.rootkit_threshold:
            return None
        sev = _severity(confidence)
        det_id = "DET-" + uuid.uuid4().hex[:8].upper()
        alt_id = "ALT-" + uuid.uuid4().hex[:8].upper()
        ts = datetime.now().strftime("%H:%M:%S")

        det = dict(detection_id=det_id, timestamp=ts, attack_type="Rootkit Intrusion",
                   detection_type="Rootkit", confidence=round(confidence,1),
                   source_ip=src_ip, dest_ip=dst_ip, protocol=protocol,
                   model="XGBoost", severity=sev)
        insert_detection(det)

        alert = {**det, "alert_id": alt_id, "acknowledged": 0}
        insert_alert(alert)
        self._recent.insert(0, alert)
        if len(self._recent) > 500:
            self._recent.pop()
        self.alert_created.emit(alert)
        logger.info("[Rootkit] conf=%.1f%% sev=%s", confidence, sev)
        return alert

    def configure(self, dos_threshold: float | None = None, rootkit_threshold: float | None = None):
        """Update alert thresholds without restarting the application."""
        if dos_threshold is not None:
            self.dos_threshold = float(dos_threshold)
        if rootkit_threshold is not None:
            self.rootkit_threshold = float(rootkit_threshold)

    def get_recent(self, n=200):
        return self._recent[:n]

    def get_statistics(self):
        return get_stats()

    def acknowledge(self, alert_id: str):
        acknowledge_alert(alert_id)
        for a in self._recent:
            if a.get('alert_id') == alert_id:
                a['acknowledged'] = 1
                break

    def acknowledge_all(self):
        acknowledge_all()
        for a in self._recent:
            a['acknowledged'] = 1

    # ── data management ──────────────────────────────────────────────────
    def clear_alerts(self):
        """Remove all alerts (DB + in-memory cache)."""
        clear_alerts()
        self._recent.clear()

    def clear_detections(self):
        """Remove all detection-log entries (DB)."""
        clear_detections()

    def reset(self):
        """Return the engine to a fresh state: wipe alerts, detections, reports."""
        reset_all()
        self._recent.clear()

_instance = None
def get_alert_engine() -> AlertEngine:
    global _instance
    if _instance is None:
        _instance = AlertEngine()
    return _instance
