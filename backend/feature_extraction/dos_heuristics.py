"""Rule-based DoS evidence scoring for captured flow summaries.

The Random Forest remains the primary detector. These rules are a conservative
backstop for PCAP analysis when a capture contains clear flood behavior but the
model confidence stays below the alert threshold because the traffic differs
from its CICIDS2017 training distribution.
"""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class DoSEvidence:
    label: str
    confidence: float
    reason: str


def _num(stats: dict, key: str, default: float = 0.0) -> float:
    try:
        return float(stats.get(key, default) or default)
    except (TypeError, ValueError):
        return default


def _ratio(part: float, whole: float) -> float:
    return 0.0 if whole <= 0 else part / whole


def _confidence(base: float, *boosts: float) -> float:
    return min(99.0, max(80.0, base + sum(boosts)))


def classify_dos_evidence(stats: dict) -> DoSEvidence | None:
    """Return DoS evidence for strong flood-like flow summaries.

    Expected stats are intentionally simple numeric counters so this module can
    be used without importing Scapy or Qt.
    """
    packets = _num(stats, "packets")
    if packets <= 0:
        return None

    proto = str(stats.get("proto", "") or "").upper()
    pps = _num(stats, "pps")
    bwd_packets = _num(stats, "bwd_packets")
    source_count = _num(stats, "source_count", 1.0)

    syn_only = _num(stats, "syn_only")
    syn_total = _num(stats, "syn_total")
    ack_total = _num(stats, "ack_total")
    icmp_echo = _num(stats, "icmp_echo")

    syn_ratio = _ratio(syn_only, packets)
    ack_ratio = _ratio(ack_total, max(syn_total, 1.0))
    bwd_ratio = _ratio(bwd_packets, packets)
    echo_ratio = _ratio(icmp_echo, packets)

    if (
        source_count >= 5
        and packets >= 300
        and pps >= 100
        and bwd_ratio <= 0.25
    ):
        conf = _confidence(
            83.0,
            min(7.0, packets / 800.0),
            min(5.0, source_count / 20.0),
            min(4.0, pps / 2500.0),
        )
        return DoSEvidence("DoS Attack", conf, "distributed target flood")

    if (
        proto.startswith("TCP")
        and syn_only >= 20
        and syn_ratio >= 0.55
        and ack_ratio <= 0.45
        and (pps >= 20 or syn_only >= 100)
    ):
        conf = _confidence(
            82.0,
            min(9.0, syn_ratio * 9.0),
            min(5.0, pps / 500.0),
            min(3.0, syn_only / 300.0),
        )
        return DoSEvidence("DoS Attack", conf, "TCP SYN flood evidence")

    if (
        proto == "UDP"
        and packets >= 100
        and (pps >= 50 or packets >= 500)
        and bwd_ratio <= 0.25
    ):
        conf = _confidence(
            81.0,
            min(8.0, packets / 500.0),
            min(6.0, pps / 1000.0),
            3.0 if bwd_ratio <= 0.05 else 0.0,
        )
        return DoSEvidence("DoS Attack", conf, "UDP flood evidence")

    if (
        proto == "ICMP"
        and icmp_echo >= 50
        and echo_ratio >= 0.5
        and (pps >= 20 or icmp_echo >= 200)
    ):
        conf = _confidence(
            81.0,
            min(8.0, echo_ratio * 8.0),
            min(5.0, pps / 600.0),
            min(3.0, icmp_echo / 300.0),
        )
        return DoSEvidence("DoS Attack", conf, "ICMP echo flood evidence")

    if packets >= 250 and pps >= 100 and bwd_ratio <= 0.10:
        conf = _confidence(
            80.0,
            min(8.0, packets / 750.0),
            min(6.0, pps / 1500.0),
            3.0,
        )
        return DoSEvidence("DoS Attack", conf, "high-rate one-way flood")

    return None
