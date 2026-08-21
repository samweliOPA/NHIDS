"""Hybrid IDS Core — combines DoS network pipeline and Rootkit host pipeline"""
import threading, time, logging
import numpy as np
from PySide6.QtCore import QObject, Signal

from backend.models.model_loader import get_model_loader
from backend.alert_engine.alert_engine import get_alert_engine
from backend.packet_processing.packet_processor import get_packet_processor
from backend.feature_extraction.feature_extractor import DoSFeatureExtractor
from backend.feature_extraction.dos_heuristics import classify_dos_evidence
from backend.feature_extraction.rootkit_heuristics import classify_rootkit_evidence, RootkitEvidence
from backend.feature_extraction.rootkit_features import (
    ProcessDescriptor, extract_process_features, tier1_signature, features_to_vector,
)
from backend.core.thread_priority import set_current_thread_priority, THREAD_PRIORITY_BELOW_NORMAL

logger = logging.getLogger("hybrid_ids")

class HybridIDS(QObject):
    detection_made = Signal(dict)
    status_changed = Signal(str, str)   # message, color
    host_stats_ready = Signal(dict)      # cpu/mem/top-processes for the Host Monitor UI

    def __init__(self):
        super().__init__()
        self._ml = get_model_loader()
        self._alert = get_alert_engine()
        self._pkt = get_packet_processor()
        self._dos_extractor = DoSFeatureExtractor(self._ml.dos_n_features)
        self._running = False
        self._dos_thread = None
        self._rk_thread  = None
        self._stats = {'dos_processed': 0, 'rk_processed': 0, 'dos_detected': 0, 'rk_detected': 0}
        # False-positive reduction: do not alert on one packet or one host sample.
        self.dos_alert_threshold = 80.0
        self.rootkit_alert_threshold = 85.0
        self.dos_min_packets = 12
        self.dos_window_seconds = 5.0
        self.dos_confirmations = 2
        self.rootkit_confirmations = 3
        self.alert_cooldown_seconds = 10.0
        self._dos_flows = {}
        self._dos_targets = {}
        self._last_flow_prune = 0.0
        self._last_target_prune = 0.0
        self._rk_streak = 0
        self.rootkit_enabled = True
        self._rk_baseline = None
        self._rk_processes = {}
        self._last_rk_prune = 0.0
        self._last_full_host_scan = 0.0
        self._host_scan_cache = None

    def start(self):
        if self._running:
            return
        self._running = True
        self._dos_thread = threading.Thread(target=self._dos_loop, daemon=True, name="dos-pipeline")
        self._rk_thread  = threading.Thread(target=self._rk_loop,  daemon=True, name="rk-pipeline")
        self._dos_thread.start()
        self._rk_thread.start()
        logger.info("Hybrid IDS started")

    def stop(self):
        self._running = False

    def reinitialize_extractors(self):
        """Re-create feature extractors once models are loaded so n_features is exact."""
        n = self._ml.dos_n_features
        if n > 0 and n != self._dos_extractor.n_features:
            self._dos_extractor = DoSFeatureExtractor(n)
            logger.info("DoS extractor reinitialized — %d features", n)


    def configure_detection(self, dos_threshold=None, rootkit_threshold=None,
                            dos_min_packets=None, dos_confirmations=None,
                            rootkit_confirmations=None):
        """Tune detection gates used to reduce false positives."""
        if dos_threshold is not None:
            self.dos_alert_threshold = float(dos_threshold)
            self._alert.configure(dos_threshold=float(dos_threshold))
        if rootkit_threshold is not None:
            self.rootkit_alert_threshold = float(rootkit_threshold)
            self._alert.configure(rootkit_threshold=float(rootkit_threshold))
        if dos_min_packets is not None:
            self.dos_min_packets = max(1, int(dos_min_packets))
        if dos_confirmations is not None:
            self.dos_confirmations = max(1, int(dos_confirmations))
        if rootkit_confirmations is not None:
            self.rootkit_confirmations = max(1, int(rootkit_confirmations))

    def set_rootkit_enabled(self, enabled: bool):
        """Pause/resume the host/rootkit scan loop (Settings -> Host Monitor Active).

        DoS network detection keeps running either way — this only controls
        whether the periodic psutil-based host scan and XGBoost rootkit
        inference execute.
        """
        self.rootkit_enabled = bool(enabled)
        if not self.rootkit_enabled:
            self._rk_streak = 0

    def _flow_key(self, pkt):
        """Build a flow key for confirmation before alerting.

        For SYN-only packets (the classic flood pattern) we intentionally drop
        the source port from the key.  hping3 --flood and most SYN-flood tools
        randomise or increment the source port with every packet, which means a
        5-tuple key would create a brand-new flow per packet and the packet
        counter would never reach dos_min_packets.  Using (src_ip, dst_ip,
        dport) collapses the entire flood into one flow so the gate trips
        correctly.

        Note this still keys on source IP, so a flood that also spoofs/rotates
        the *source address* (e.g. hping3 --rand-source) defeats this gate
        entirely — every packet becomes a brand-new one-packet flow that never
        reaches dos_min_packets, and the flow table grows without bound. That
        case is handled separately by the destination-keyed target gate in
        ``_target_key`` / ``_update_target_gate``, which ignores source address.
        """
        try:
            from scapy.layers.inet import IP, TCP, UDP, ICMP
            if not pkt.haslayer(IP):
                return None
            ip = pkt[IP]
            if pkt.haslayer(TCP):
                tcp = pkt[TCP]
                syn_only = bool(tcp.flags & 0x02) and not bool(tcp.flags & 0x10)
                if syn_only:
                    return (ip.src, ip.dst, 0, int(tcp.dport), 'TCP_SYN')
                return (ip.src, ip.dst, int(tcp.sport), int(tcp.dport), 'TCP')
            if pkt.haslayer(UDP):
                return (ip.src, ip.dst, int(pkt[UDP].sport), int(pkt[UDP].dport), 'UDP')
            if pkt.haslayer(ICMP):
                return (ip.src, ip.dst, 0, int(pkt[ICMP].type), 'ICMP')
            return (ip.src, ip.dst, 0, 0, str(ip.proto))
        except Exception:
            return None

    def _target_key(self, pkt):
        """Key by destination service only (source address ignored).

        Distributed and spoofed-source floods put a different source IP on
        every packet, so the per-flow gate above never accumulates enough
        packets to fire. Aggregating by destination catches that pattern:
        many packets hitting one (dst, port, proto) regardless of who they
        claim to be from.
        """
        try:
            from scapy.layers.inet import IP, TCP, UDP, ICMP
            if not pkt.haslayer(IP):
                return None
            ip = pkt[IP]
            if pkt.haslayer(TCP):
                return (ip.dst, int(pkt[TCP].dport), 'TCP')
            if pkt.haslayer(UDP):
                return (ip.dst, int(pkt[UDP].dport), 'UDP')
            if pkt.haslayer(ICMP):
                return (ip.dst, int(pkt[ICMP].type), 'ICMP')
            return (ip.dst, 0, str(ip.proto))
        except Exception:
            return None

    @staticmethod
    def _packet_flags(pkt):
        """Return (proto, syn_only, syn, ack, icmp_echo) tallies for one packet."""
        from scapy.layers.inet import TCP, UDP, ICMP
        if pkt.haslayer(TCP):
            flags = int(pkt[TCP].flags)
            syn = int(bool(flags & 0x02))
            ack = int(bool(flags & 0x10))
            return 'TCP', int(syn and not ack), syn, ack, 0
        if pkt.haslayer(UDP):
            return 'UDP', 0, 0, 0, 0
        if pkt.haslayer(ICMP):
            return 'ICMP', 0, 0, 0, int(int(pkt[ICMP].type) == 8)
        return 'OTHER', 0, 0, 0, 0

    def _prune_table(self, table: dict, now: float, last_prune: float) -> float:
        """Bound a keyed table's size without paying an O(n) scan on every packet.

        A flood with randomised/spoofed source IPs mints a brand-new flow key
        per packet, so without throttling, this scan runs on nearly every
        packet once the table crosses 3000 entries — that O(n) dict scan on
        every packet at flood packet rates (thousands/sec) was itself enough
        to starve the Qt event loop, producing the same "Not Responding"
        freeze that the wirelen/single-thread-model fixes elsewhere address.
        Running the scan at most once per second bounds the worst case
        regardless of how many unique keys the flood generates.
        """
        if len(table) <= 3000 or now - last_prune < 1.0:
            return last_prune
        stale = [k for k, v in table.items() if now - v.get('last_seen', now) > 30]
        for k in stale:
            table.pop(k, None)
        if len(table) > 3000:
            oldest = sorted(table, key=lambda k: table[k].get('last_seen', 0))
            for k in oldest[:1000]:
                table.pop(k, None)
        return now

    def _update_flow_gate(self, pkt):
        now = time.time()
        key = self._flow_key(pkt)
        if key is None:
            return None, None, False
        rec = self._dos_flows.get(key)
        if rec is None or now - rec.get('first_seen', now) > self.dos_window_seconds:
            rec = {'first_seen': now, 'last_seen': now, 'count': 0,
                   'confirmations': 0, 'last_alert': 0.0, 'packets': [],
                   'syn_only': 0, 'syn_total': 0, 'ack_total': 0, 'icmp_echo': 0, 'proto': ''}
            self._dos_flows[key] = rec
        rec['count'] += 1
        rec['last_seen'] = now
        proto, syn_only, syn, ack, icmp_echo = self._packet_flags(pkt)
        rec['proto'] = proto
        rec['syn_only'] += syn_only
        rec['syn_total'] += syn
        rec['ack_total'] += ack
        rec['icmp_echo'] += icmp_echo
        # Keep a bounded window of real packets for this flow so we can compute
        # genuine flow-level statistics (duration, packets/s, IAT, flag counts)
        # instead of fabricated per-packet values. Capped well above
        # dos_min_packets to bound memory across thousands of concurrent flows.
        rec['packets'].append(pkt)
        if len(rec['packets']) > 20:
            rec['packets'].pop(0)
        self._last_flow_prune = self._prune_table(self._dos_flows, now, self._last_flow_prune)
        return key, rec, rec['count'] >= self.dos_min_packets

    def _update_target_gate(self, pkt):
        """Destination-keyed aggregate gate — catches spoofed/distributed floods
        that the per-source flow gate above cannot (see ``_target_key``)."""
        now = time.time()
        key = self._target_key(pkt)
        if key is None:
            return None, None, False
        rec = self._dos_targets.get(key)
        if rec is None or now - rec.get('first_seen', now) > self.dos_window_seconds:
            rec = {'first_seen': now, 'last_seen': now, 'count': 0,
                   'confirmations': 0, 'last_alert': 0.0,
                   'syn_only': 0, 'syn_total': 0, 'ack_total': 0, 'icmp_echo': 0,
                   'proto': '', 'sources': set()}
            self._dos_targets[key] = rec
        rec['count'] += 1
        rec['last_seen'] = now
        proto, syn_only, syn, ack, icmp_echo = self._packet_flags(pkt)
        rec['proto'] = proto
        rec['syn_only'] += syn_only
        rec['syn_total'] += syn
        rec['ack_total'] += ack
        rec['icmp_echo'] += icmp_echo
        try:
            from scapy.layers.inet import IP
            if pkt.haslayer(IP):
                if len(rec['sources']) < 200:
                    rec['sources'].add(pkt[IP].src)
        except Exception:
            pass
        self._last_target_prune = self._prune_table(self._dos_targets, now, self._last_target_prune)
        # Distributed/spoofed floods need a higher bar than a single confirmed
        # flow before we trust the aggregate, since "many sources hitting one
        # destination" also describes a popular server under normal load.
        ready = rec['count'] >= max(self.dos_min_packets * 3, 30)
        return key, rec, ready

    @staticmethod
    def _flow_evidence_stats(rec: dict, now: float, source_count: int = 1) -> dict:
        elapsed = max(now - rec['first_seen'], 1e-3)
        return {
            'packets': rec['count'],
            'proto': rec.get('proto', ''),
            'pps': rec['count'] / elapsed,
            'bwd_packets': 0,
            'source_count': source_count,
            'syn_only': rec.get('syn_only', 0),
            'syn_total': rec.get('syn_total', 0),
            'ack_total': rec.get('ack_total', 0),
            'icmp_echo': rec.get('icmp_echo', 0),
        }

    @staticmethod
    def _combine_model_and_evidence(label, conf, evidence):
        """Merge the ML model's prediction with the rule-based evidence backstop.

        The Random Forest was trained on CICIDS2017 flow aggregates whose
        scale (duration, bytes/s) differs from what a short rolling capture
        window produces live, so a real flood can legitimately fail to cross
        the model's confidence threshold. ``classify_dos_evidence`` (see
        dos_heuristics.py) is a conservative, explainable backstop for exactly
        that case — already used by the PCAP analyser, now also wired into
        live capture. Either signal alone is enough to flag DoS.
        """
        model_hit = bool(label and label != 'BENIGN')
        evidence_hit = evidence is not None
        if model_hit and evidence_hit:
            return (label if conf >= evidence.confidence else evidence.label), max(conf, evidence.confidence)
        if model_hit:
            return label, conf
        if evidence_hit:
            return evidence.label, evidence.confidence
        return None, 0.0

    def _confirm_and_alert(self, rec: dict, pkt, label, conf, src_override=None):
        if label and label != 'BENIGN' and conf >= self.dos_alert_threshold:
            rec['confirmations'] = rec.get('confirmations', 0) + 1
            now = time.time()
            if (rec['confirmations'] >= self.dos_confirmations and
                    now - rec.get('last_alert', 0.0) >= self.alert_cooldown_seconds):
                self._stats['dos_detected'] += 1
                from scapy.layers.inet import IP, TCP, UDP
                src = src_override or (pkt[IP].src if pkt.haslayer(IP) else '0.0.0.0')
                dst = pkt[IP].dst if pkt.haslayer(IP) else '0.0.0.0'
                proto = 'TCP' if pkt.haslayer(TCP) else 'UDP' if pkt.haslayer(UDP) else 'ICMP'
                alert = self._alert.process_dos(label, conf, src, dst, proto)
                rec['last_alert'] = now
                rec['confirmations'] = 0
                if alert:
                    self.detection_made.emit(alert)
        else:
            rec['confirmations'] = 0

    def _evaluate_flow(self, pkt, key, flow_rec):
        # Rate-limit ML predictions per flow. During a flood the gate
        # triggers on every packet — at 10 kpps this would call the RF
        # model thousands of times/second, saturating the CPU and
        # starving the Qt event loop. One prediction per 100 ms per
        # flow is enough to confirm DoS in < 300 ms.
        now = time.time()
        if now - flow_rec.get('last_predict', 0.0) < 0.1:
            return
        flow_rec['last_predict'] = now

        # Use real flow-level features (genuine packet count/timing/flag
        # stats from the buffered packets) instead of single-packet
        # fabricated values — the model was trained on CICIDS2017 flow
        # aggregates and cannot discriminate BENIGN vs DoS from a vector
        # that is mostly zeros with a couple of hardcoded magic numbers.
        fv = self._dos_extractor.extract_flow_features(flow_rec['packets'])
        label, conf = self._ml.predict_dos(fv)
        evidence = classify_dos_evidence(self._flow_evidence_stats(flow_rec, now))

        # Diagnostic: log the first prediction result for each new flow
        # so the detection path is visible in the INFO log.
        if not flow_rec.get('diag_logged'):
            flow_rec['diag_logged'] = True
            logger.info("[DoS diag] flow=%s label=%s conf=%.1f%% evidence=%s pkts=%d pps=%.0f syn=%.0f",
                        key, label, conf, evidence, len(flow_rec['packets']), fv[15], fv[46])

        final_label, final_conf = self._combine_model_and_evidence(label, conf, evidence)
        self._confirm_and_alert(flow_rec, pkt, final_label, final_conf)

    # Below this many distinct source IPs, a destination getting hit hard is
    # already covered by the per-flow gate (single attacker -> single flow).
    # Without this floor, the target gate would independently re-confirm and
    # re-alert on the exact same single-source flood the flow gate already
    # reported, producing duplicate "CRITICAL" entries in the Alert/Detection
    # UI for one real attack — a confusing double-count, not two attacks.
    MIN_SOURCES_FOR_TARGET_ALERT = 5

    def _evaluate_target(self, pkt, key, target_rec):
        now = time.time()
        if now - target_rec.get('last_predict', 0.0) < 0.2:
            return
        target_rec['last_predict'] = now
        source_count = len(target_rec.get('sources', ())) or 1
        if source_count < self.MIN_SOURCES_FOR_TARGET_ALERT:
            return
        evidence = classify_dos_evidence(self._flow_evidence_stats(target_rec, now, source_count))
        label = evidence.label if evidence else None
        conf = evidence.confidence if evidence else 0.0
        src_override = f"{source_count} sources"
        self._confirm_and_alert(target_rec, pkt, label, conf, src_override=src_override)

    def _dos_loop(self):
        """Consume packets, confirm flow/target behavior, then predict and alert."""
        set_current_thread_priority(THREAD_PRIORITY_BELOW_NORMAL)
        while self._running:
            pkt = self._pkt.get_packet(timeout=0.2)
            if pkt is None:
                continue
            try:
                self._stats['dos_processed'] += 1
                flow_key, flow_rec, flow_ready = self._update_flow_gate(pkt)
                target_key, target_rec, target_ready = self._update_target_gate(pkt)

                if flow_ready:
                    self._evaluate_flow(pkt, flow_key, flow_rec)
                if target_ready:
                    self._evaluate_target(pkt, target_key, target_rec)
            except Exception as e:
                logger.warning("DoS loop error: %s", e)

    def _rk_loop(self):
        """Periodically scan host/process state and run rootkit detection.

        Two independent detection paths run each cycle, mirroring the
        DoS pipeline's flow-gate/target-gate split:
          A. Whole-system resource-anomaly evidence (rootkit_heuristics.py) —
             catches broad system-wide anomalies (mass process spawning,
             sustained memory/thread growth) that don't hinge on any single
             process's identity.
          B. Per-process Tier-1 signature + ML behavioral scoring
             (rootkit_features.py, ADFA-WD-SAA-trained model) — catches
             specific, well-evidenced attack patterns (a network-facing
             service spawning a shell, a service spawning a GUI app).
        Either path can independently confirm and alert.
        """
        set_current_thread_priority(THREAD_PRIORITY_BELOW_NORMAL)
        while self._running:
            if not self.rootkit_enabled:
                # Paused via Settings -> Host Monitor Active. Check back in
                # 1s rather than the full 3s cadence so re-enabling feels
                # responsive.
                time.sleep(1)
                continue
            try:
                proc_records, host_summary = self._collect_host_summary()
                if host_summary is not None:
                    self.host_stats_ready.emit(host_summary)
                self._stats['rk_processed'] += 1

                # Path A: whole-system resource-anomaly evidence.
                evidence = self._evaluate_rootkit_evidence(host_summary)
                if evidence is not None and evidence.confidence >= self.rootkit_alert_threshold:
                    self._rk_streak += 1
                    if self._rk_streak >= self.rootkit_confirmations:
                        self._stats['rk_detected'] += 1
                        alert = self._alert.process_rootkit(
                            evidence.label, evidence.confidence,
                            src_ip="host-wide", protocol=evidence.reason)
                        self._rk_streak = 0
                        if alert:
                            self.detection_made.emit(alert)
                else:
                    self._rk_streak = 0

                # Path B: per-process Tier-1 signature + ML scoring.
                self._score_processes(proc_records)
            except Exception as e:
                logger.warning("Rootkit loop error: %s", e)
            time.sleep(3)  # Check every 3 seconds

    def _evaluate_rootkit_evidence(self, host_summary):
        """Rule-based backstop for whole-system resource anomalies (see
        rootkit_heuristics.py): flags sustained multi-metric deviation
        (process count, thread count, memory) from a slowly-adapting
        baseline. The baseline is frozen (not updated) while evidence is
        present, so a sustained attack can't "normalize" itself into the
        new baseline.
        """
        if host_summary is None:
            return None
        current = {
            'proc_count': host_summary.get('proc_count', 0),
            'total_threads': host_summary.get('total_threads', 0.0),
            'mem_percent': host_summary.get('mem_percent', 0.0),
        }
        if self._rk_baseline is None:
            self._rk_baseline = dict(current)
            return None
        evidence = classify_rootkit_evidence(current, self._rk_baseline)
        if evidence is None:
            self._rk_baseline = {k: 0.9 * self._rk_baseline[k] + 0.1 * current[k] for k in current}
        return evidence

    # Refresh the expensive per-process cpu%/mem%/thread-count scan roughly
    # every third rk_loop cycle instead of every single one. Profiling on
    # this machine showed psutil.process_iter() with the 'cpu_percent'
    # attribute costs ~1.0-1.5s regardless of which other attrs ride along
    # with it (a per-process syscall cost, not something batching avoids).
    # Neither the Host Monitor UI nor the whole-system resource-anomaly
    # evidence check needs that at exactly 3s granularity, so caching it
    # cuts that cost's average/worst-case GIL-contention impact roughly
    # 3x. The name/ppid scan _score_processes needs for Tier-1 rootkit
    # detection is NOT cached — it stays fresh every cycle (~10-25ms, cheap)
    # since that's the security-critical, real-time part.
    FULL_HOST_SCAN_INTERVAL = 9.0

    def _collect_host_summary(self):
        """Build BOTH the Host Monitor UI summary and the lightweight
        per-process records _score_processes needs (name/ppid), the latter
        always freshly scanned every call regardless of the cache above.

        Deliberately separate psutil.process_iter() calls for name vs ppid:
        requesting them together in the same call was measured to take
        ~2.3s on this machine vs ~5ms and ~23ms fetched separately —
        combining them appears to defeat psutil's internal Windows
        oneshot-batching for this particular attribute pair. That
        multi-second stall was landing inside the 3s rk_loop cadence and
        was enough GIL contention to visibly delay the DoS thread's flow
        confirmations (verified: caused DoS alerts to fire a full test
        scenario late). Two fast calls beat one slow "optimized" one here.

        Returns (proc_records, ui_summary_dict_or_None). proc_records is a
        list of dicts: {pid, name, ppid}.
        """
        import psutil
        proc_records = []
        summary = None
        try:
            # Extract plain values (pid/name/ppid ints+strings) INSIDE each
            # process_iter() call's own comprehension, not by holding onto
            # Process objects across calls. psutil caches Process instances
            # per-PID and reuses them across process_iter() calls; `.info`
            # is a live view of whatever attrs were LAST fetched for that
            # cached object, not a snapshot — running the second
            # process_iter(['pid','ppid']) call retroactively wiped 'name'
            # out of the first call's already-collected .info dicts (verified:
            # every proc_records['name'] came back empty once both calls had
            # run), which silently defeated Tier-1 rootkit detection since
            # every process appeared nameless.
            name_by_pid = {p.info['pid']: (p.info.get('name') or '')
                           for p in psutil.process_iter(['pid', 'name'])}
            ppid_by_pid = {p.info['pid']: p.info.get('ppid')
                           for p in psutil.process_iter(['pid', 'ppid'])}
            proc_records = [
                {'pid': pid, 'name': name, 'ppid': ppid_by_pid.get(pid)}
                for pid, name in name_by_pid.items()
            ]

            now = time.time()
            if now - self._last_full_host_scan >= self.FULL_HOST_SCAN_INTERVAL:
                full_procs = list(psutil.process_iter(
                    ['pid', 'name', 'num_threads', 'memory_percent', 'cpu_percent']))
                cpu = psutil.cpu_percent(interval=0.1)
                mem_percent = psutil.virtual_memory().percent
                self._host_scan_cache = self._build_host_summary(full_procs, cpu, mem_percent, len(name_by_pid))
                self._last_full_host_scan = now
            elif self._host_scan_cache is not None:
                self._host_scan_cache = {**self._host_scan_cache, 'proc_count': len(name_by_pid)}
            summary = self._host_scan_cache
        except Exception as e:
            logger.warning("Host summary collection error: %s", e)
        return proc_records, summary

    @staticmethod
    def _build_host_summary(procs, cpu, mem_percent, proc_count):
        total_threads = sum((p.info.get('num_threads') or 0) for p in procs)
        top = sorted(procs, key=lambda p: p.info.get('cpu_percent') or 0, reverse=True)[:20]
        return {
            'cpu': cpu,
            'mem_percent': mem_percent,
            'proc_count': proc_count,
            'total_threads': float(total_threads),
            'top': [
                (p.info.get('pid', ''), p.info.get('name', '') or '',
                 p.info.get('cpu_percent') or 0, p.info.get('memory_percent') or 0)
                for p in top
            ],
        }

    def _score_processes(self, proc_records):
        """Per-process Tier-1 signature check + Tier-2 ML behavioral scoring.

        Stage 1 (cheap, every process): name/parent/child-count/path-tier —
        no extra syscalls beyond .exe(), enough to evaluate the Tier-1
        parent-child signature (rootkit_features.tier1_signature).

        Stage 2 (module list via memory_maps(), one extra syscall) only runs
        for processes that already tripped the Tier-1 signature — in normal
        operation that's zero or a handful of processes per scan, not all
        ~250-300 of them, so this stays cheap regardless of how many
        processes are running (the exact class of psutil-scan cost that
        caused the UI freeze fixed earlier in this project).
        """
        import psutil

        pid_to_name = {r['pid']: (r.get('name') or '') for r in proc_records}
        child_count = {}
        for r in proc_records:
            ppid = r.get('ppid')
            if ppid is not None:
                child_count[ppid] = child_count.get(ppid, 0) + 1

        now = time.time()
        self._last_rk_prune = self._prune_table(self._rk_processes, now, self._last_rk_prune)

        for r in proc_records:
            pid = r['pid']
            name = r.get('name') or ''
            ppid = r.get('ppid')
            parent_name = pid_to_name.get(ppid, '')

            # Stage 1: name/parent/child-count ONLY — zero per-process
            # syscalls. path_trust_tier is irrelevant to tier1_signature
            # (which only looks at the two parent-child anomaly flags), so
            # image_path is deliberately left blank here; fetching it via
            # psutil.Process(pid).exe() for every one of ~270 processes
            # every 3s (a real OpenProcess + QueryFullProcessImageName
            # syscall each) was the previous version of this function's bug
            # — it defeated its own "stage 1 is cheap" design and measurably
            # slowed the DoS thread down via GIL contention (~1.2s/scan
            # instead of ~20ms, verified by profiling). Only the rare
            # Tier-1 candidate below now pays that cost.
            desc = ProcessDescriptor(
                name=name, parent_name=parent_name,
                child_count=child_count.get(pid, 0),
            )
            feat = extract_process_features(desc)
            reason = tier1_signature(desc, feat)
            if reason is None:
                continue  # not a Tier-1 candidate this scan — skip all per-process syscalls

            # Stage 2 (rare — only Tier-1 candidates reach here): fetch the
            # image path, create_time, command line, and module list.
            # cmdline is what lets extract_process_features recognize
            # legitimate DCOM/COM local-server activation (e.g. svchost.exe
            # launching rundll32.exe shell32.dll,SHCreateLocalServerRunDll
            # ...-Embedding for ShellWindows) — that context isn't available
            # in the cheap Stage-1 scan, so it can only narrow the verdict
            # here, never widen it.
            try:
                p = psutil.Process(pid)
                desc.image_path = p.exe()
                create_time = p.create_time()
                desc.cmdline = " ".join(p.cmdline())
            except Exception:
                create_time = 0.0
            key = (pid, create_time)
            rec = self._rk_processes.get(key)
            if rec is None:
                rec = {'confirmations': 0, 'last_alert': 0.0, 'last_seen': now}
                self._rk_processes[key] = rec
            rec['last_seen'] = now

            try:
                mmaps = psutil.Process(pid).memory_maps()
                desc.module_paths = [m.path for m in mmaps]
            except Exception:
                pass
            feat = extract_process_features(desc)  # recompute with full path+modules+cmdline
            reason = tier1_signature(desc, feat)
            if reason is None:
                # Looked anomalous on the cheap Stage-1 scan, but the full
                # command line (only available now) matches a recognized
                # benign pattern — stand down instead of alerting on stale
                # Stage-1 evidence.
                rec['confirmations'] = 0
                continue

            label, conf = self._ml.predict_rootkit(np.asarray(
                features_to_vector(feat), dtype=np.float32))
            evidence = RootkitEvidence("Rootkit", 95.0, reason)
            final_label, final_conf = self._combine_model_and_evidence(label, conf, evidence)

            if final_label and final_label != 'BENIGN' and final_conf >= self.rootkit_alert_threshold:
                rec['confirmations'] += 1
                if (rec['confirmations'] >= self.rootkit_confirmations
                        and now - rec['last_alert'] >= self.alert_cooldown_seconds):
                    self._stats['rk_detected'] += 1
                    alert = self._alert.process_rootkit(
                        final_label, final_conf,
                        src_ip=f"{name} (PID {pid})",
                        dst_ip=desc.image_path or "localhost",
                        protocol=reason)
                    rec['last_alert'] = now
                    rec['confirmations'] = 0
                    if alert:
                        self.detection_made.emit(alert)
            else:
                rec['confirmations'] = 0

    def get_statistics(self):
        return dict(self._stats)

_instance = None
def get_hybrid_ids() -> HybridIDS:
    global _instance
    if _instance is None:
        _instance = HybridIDS()
    return _instance
