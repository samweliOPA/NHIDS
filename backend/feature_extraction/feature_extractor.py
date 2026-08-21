"""Feature Extractor — flow-level features for DoS detection (CICIDS2017 format)"""
import numpy as np
import logging

logger = logging.getLogger("feature_extractor")

N_FEATURES = 82  # CICIDS2017 feature count


class DoSFeatureExtractor:
    """
    Extracts flow-level features matching CICIDS2017 format.
    Groups packets into flows and computes aggregate statistics.
    """

    def __init__(self, n_features: int = 82):
        self.n_features = n_features or 82  # guard against 0 when models haven't loaded yet

    def extract_flow_features(self, packets: list) -> np.ndarray:
        """
        Extract proper CICIDS2017 flow-level features from a list of packets
        belonging to the same flow. Much more accurate than per-packet.

        Index layout below matches models/engine_config.json's "dos_features"
        list EXACTLY (verified against the RF model's trained column order) —
        do not reorder without re-checking that list. A previous version of
        this method had several indices off (e.g. writing FIN count to the
        "Fwd PSH Flags" slot, Packet Length Min into the "Packet Length Max"
        slot), which fed the model a scrambled vector and made every
        prediction collapse to a constant low-confidence BENIGN regardless of
        the actual traffic pattern.
        """
        from scapy.layers.inet import IP, TCP, UDP, ICMP

        v = np.zeros(self.n_features, dtype=np.float32)
        if not packets:
            return v

        ip_pkts = [p for p in packets if p.haslayer(IP)]
        if not ip_pkts:
            return v

        first = ip_pkts[0]
        ip = first[IP]

        v[0] = float(ip.proto)  # Protocol

        def _pkt_len(p):
            # Avoid len(p) (Packet.__len__ re-serializes every layer); the
            # capture already recorded the real wire length on .wirelen.
            return getattr(p, "wirelen", None) or len(p)

        lengths = [_pkt_len(p) for p in ip_pkts]
        n = len(lengths)

        timestamps = sorted(float(p.time) for p in ip_pkts)
        duration_s = max(timestamps[-1] - timestamps[0], 1e-6)
        v[1] = duration_s * 1e6  # Flow Duration (microseconds)

        # Fwd = src to dst, Bwd = dst to src
        src = ip.src
        fwd = [p for p in ip_pkts if p[IP].src == src]
        bwd = [p for p in ip_pkts if p[IP].src != src]

        fwd_lens = [_pkt_len(p) for p in fwd]
        bwd_lens = [_pkt_len(p) for p in bwd]

        v[2] = float(len(fwd))                    # Total Fwd Packet
        v[3] = float(len(bwd))                    # Total Bwd packets
        v[4] = float(sum(fwd_lens))                # Total Length of Fwd Packet
        v[5] = float(sum(bwd_lens))                # Total Length of Bwd Packet

        if fwd_lens:
            v[6] = float(max(fwd_lens))            # Fwd Packet Length Max
            v[7] = float(min(fwd_lens))            # Fwd Packet Length Min
            v[8] = float(np.mean(fwd_lens))        # Fwd Packet Length Mean
            v[9] = float(np.std(fwd_lens))         # Fwd Packet Length Std
        if bwd_lens:
            v[10] = float(max(bwd_lens))           # Bwd Packet Length Max
            v[11] = float(min(bwd_lens))           # Bwd Packet Length Min
            v[12] = float(np.mean(bwd_lens))       # Bwd Packet Length Mean
            v[13] = float(np.std(bwd_lens))        # Bwd Packet Length Std

        v[14] = float(sum(lengths)) * 8 / duration_s  # Flow Bytes/s
        v[15] = float(n) / duration_s                  # Flow Packets/s

        if len(timestamps) > 1:
            iats = np.diff(timestamps) * 1e6
            v[16] = float(np.mean(iats))   # Flow IAT Mean
            v[17] = float(np.std(iats))    # Flow IAT Std
            v[18] = float(np.max(iats))    # Flow IAT Max
            v[19] = float(np.min(iats))    # Flow IAT Min

        fwd_ts = sorted(float(p.time) for p in fwd)
        if len(fwd_ts) > 1:
            fwd_iats = np.diff(fwd_ts) * 1e6
            v[20] = float(fwd_ts[-1] - fwd_ts[0]) * 1e6  # Fwd IAT Total
            v[21] = float(np.mean(fwd_iats))             # Fwd IAT Mean
            v[22] = float(np.std(fwd_iats))              # Fwd IAT Std
            v[23] = float(np.max(fwd_iats))              # Fwd IAT Max
            v[24] = float(np.min(fwd_iats))              # Fwd IAT Min

        bwd_ts = sorted(float(p.time) for p in bwd)
        if len(bwd_ts) > 1:
            bwd_iats = np.diff(bwd_ts) * 1e6
            v[25] = float(bwd_ts[-1] - bwd_ts[0]) * 1e6  # Bwd IAT Total
            v[26] = float(np.mean(bwd_iats))             # Bwd IAT Mean
            v[27] = float(np.std(bwd_iats))              # Bwd IAT Std
            v[28] = float(np.max(bwd_iats))              # Bwd IAT Max
            v[29] = float(np.min(bwd_iats))              # Bwd IAT Min

        def _flags(pkts):
            fin = syn = rst = psh = ack = urg = cwr = ece = 0
            for p in pkts:
                if p.haslayer(TCP):
                    f = int(p[TCP].flags)
                    fin += int(bool(f & 0x01)); syn += int(bool(f & 0x02))
                    rst += int(bool(f & 0x04)); psh += int(bool(f & 0x08))
                    ack += int(bool(f & 0x10)); urg += int(bool(f & 0x20))
                    ece += int(bool(f & 0x40)); cwr += int(bool(f & 0x80))
            return fin, syn, rst, psh, ack, urg, cwr, ece

        f_fin, f_syn, f_rst, f_psh, f_ack, f_urg, f_cwr, f_ece = _flags(fwd)
        b_fin, b_syn, b_rst, b_psh, b_ack, b_urg, b_cwr, b_ece = _flags(bwd)

        v[30] = float(f_psh)   # Fwd PSH Flags
        v[31] = float(b_psh)   # Bwd PSH Flags
        v[32] = float(f_urg)   # Fwd URG Flags
        v[33] = float(b_urg)   # Bwd URG Flags
        v[34] = float(f_rst)   # Fwd RST Flags
        v[35] = float(b_rst)   # Bwd RST Flags

        # dataofs is an auto-computed TCP field — normally always populated by
        # libpcap dissection on real captured traffic, but defensively guard
        # against None (e.g. a malformed/truncated capture) rather than
        # letting one bad packet raise and silently drop the whole flow
        # evaluation for this cycle.
        v[36] = float(sum(int(p[TCP].dataofs or 5) * 4 for p in fwd if p.haslayer(TCP)))  # Fwd Header Length
        v[37] = float(sum(int(p[TCP].dataofs or 5) * 4 for p in bwd if p.haslayer(TCP)))  # Bwd Header Length

        v[38] = float(len(fwd)) / duration_s   # Fwd Packets/s
        v[39] = float(len(bwd)) / duration_s   # Bwd Packets/s

        v[40] = float(min(lengths))            # Packet Length Min
        v[41] = float(max(lengths))            # Packet Length Max
        v[42] = float(np.mean(lengths))        # Packet Length Mean
        v[43] = float(np.std(lengths))         # Packet Length Std
        v[44] = float(np.var(lengths))         # Packet Length Variance

        a_fin, a_syn, a_rst, a_psh, a_ack, a_urg, a_cwr, a_ece = _flags(ip_pkts)
        v[45] = float(a_fin)   # FIN Flag Count
        v[46] = float(a_syn)   # SYN Flag Count
        v[47] = float(a_rst)   # RST Flag Count
        v[48] = float(a_psh)   # PSH Flag Count
        v[49] = float(a_ack)   # ACK Flag Count
        v[50] = float(a_urg)   # URG Flag Count
        v[51] = float(a_cwr)   # CWR Flag Count
        v[52] = float(a_ece)   # ECE Flag Count

        v[53] = float(len(bwd)) / max(len(fwd), 1)         # Down/Up Ratio
        v[54] = float(np.mean(lengths))                     # Average Packet Size
        v[55] = float(np.mean(fwd_lens)) if fwd_lens else 0.0  # Fwd Segment Size Avg
        v[56] = float(np.mean(bwd_lens)) if bwd_lens else 0.0  # Bwd Segment Size Avg

        # Bulk transfer features (57-62) left at zero — not meaningful over a
        # short rolling capture window without true bulk-burst detection.

        v[63] = v[2]   # Subflow Fwd Packets
        v[64] = v[4]   # Subflow Fwd Bytes
        v[65] = v[3]   # Subflow Bwd Packets
        v[66] = v[5]   # Subflow Bwd Bytes

        fwd_tcp = [p for p in fwd if p.haslayer(TCP)]
        bwd_tcp = [p for p in bwd if p.haslayer(TCP)]
        v[67] = float(fwd_tcp[0][TCP].window) if fwd_tcp else 0.0   # FWD Init Win Bytes
        v[68] = float(bwd_tcp[0][TCP].window) if bwd_tcp else 0.0   # Bwd Init Win Bytes

        def _has_payload(p):
            if p.haslayer(TCP):
                return len(bytes(p[TCP].payload)) > 0
            if p.haslayer(UDP):
                return len(bytes(p[UDP].payload)) > 0
            return len(bytes(p[IP].payload)) > 0

        v[69] = float(sum(1 for p in fwd if _has_payload(p)))   # Fwd Act Data Pkts
        fwd_hdr_lens = [int(p[TCP].dataofs or 5) * 4 for p in fwd if p.haslayer(TCP)]
        v[70] = float(min(fwd_hdr_lens)) if fwd_hdr_lens else 0.0   # Fwd Seg Size Min

        # Active/Idle features (71-78) left at zero — require multi-burst gap
        # analysis that isn't meaningful over a short rolling window.

        for p in ip_pkts:
            if p.haslayer(ICMP):
                v[79] = float(p[ICMP].code)   # ICMP Code
                v[80] = float(p[ICMP].type)   # ICMP Type
                break

        v[81] = duration_s * 1e6   # Total TCP Flow Time

        return v
