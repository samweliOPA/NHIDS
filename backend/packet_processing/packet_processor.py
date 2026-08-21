"""Packet Processor - live network capture using Scapy."""
import json
import logging
import os
import queue
import re
import socket
import threading
import time
from collections import deque
from datetime import datetime

from PySide6.QtCore import QObject, Signal

from backend.core.thread_priority import set_current_thread_priority, THREAD_PRIORITY_BELOW_NORMAL

logger = logging.getLogger("packet_processor")

_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
_ENGINE_CONFIG = os.path.join(_ROOT, "models", "engine_config.json")

DEFAULT_CAPTURE_POLICY = {
    "detection_interface": "",
    "detection_interface_mac": "",
    "require_explicit_interface": True,
    "require_no_ip": False,
    "block_default_route_interface": False,
    "bpf_filter": "tcp or udp or icmp",
    "ui_packets_per_second": 25,
}

# Explicit opt-in sentinel for "capture on every currently-live interface"
# (Scapy's AsyncSniffer natively accepts iface=<list>). This is deliberately
# a distinct, explicit choice from the empty/"auto"/"default" values above —
# those remain rejected (no *implicit* interface selection), while this one
# is a real, named mode the UI offers the user to pick on purpose.
ALL_INTERFACES_SENTINEL = "__ALL_LIVE_INTERFACES__"


class PacketProcessor(QObject):
    packet_received = Signal(dict)
    capture_started = Signal(str)
    capture_stopped = Signal()
    capture_error = Signal(str)
    stats_updated = Signal(dict)

    def __init__(self):
        super().__init__()
        self._thread: threading.Thread | None = None
        self._stats_thread: threading.Thread | None = None
        self._sniffer = None
        self._stop_event = threading.Event()
        self._capturing = False
        self._interface = None
        self._bpf_filter = "tcp or udp or icmp"
        self._capture_policy = self._load_capture_policy()
        self._bpf_filter = self._capture_policy.get("bpf_filter", self._bpf_filter)
        self._ui_packets_per_second = self._configured_ui_packet_rate()
        self._ui_emit_interval = 1.0 / max(1, self._ui_packets_per_second)
        self._last_ui_emit = 0.0
        self._buffer_size = 10000
        self._buffer: queue.Queue = queue.Queue(maxsize=self._buffer_size)
        self._stats = {
            "session_packets": 0,
            "session_bytes": 0,
            "tcp_packets": 0,
            "udp_packets": 0,
            "icmp_packets": 0,
            "other_packets": 0,
            "pps": 0,
            "dropped": 0,
            "ui_sampled": 0,
            "start_time": None,
            "duration": 0,
        }
        self._pkt_count_window = deque()
        self._stats_lock = threading.Lock()
        self._recent_packets = deque(maxlen=500)

    def _configured_ui_packet_rate(self) -> int:
        try:
            return max(1, int(self._capture_policy.get("ui_packets_per_second", 25)))
        except (TypeError, ValueError):
            return 25

    @staticmethod
    def _load_capture_policy() -> dict:
        policy = dict(DEFAULT_CAPTURE_POLICY)
        try:
            with open(_ENGINE_CONFIG, encoding="utf-8") as f:
                cfg = json.load(f)
            policy.update(cfg.get("capture", {}))
        except Exception as e:
            logger.warning("Capture policy load failed: %s", e)
        return policy

    @property
    def capture_policy(self) -> dict:
        self._capture_policy = self._load_capture_policy()
        return dict(self._capture_policy)

    @staticmethod
    def _norm_mac(value: str | None) -> str:
        return re.sub(r"[^0-9a-f]", "", str(value or "").lower())

    @staticmethod
    def _matches_interface(info: dict, value: str | None) -> bool:
        needle = str(value or "").strip().lower()
        if not needle:
            return False
        fields = [
            info.get("name"),
            info.get("friendly_name"),
            info.get("display"),
            info.get("addr"),
        ]
        if any(str(v or "").strip().lower() == needle for v in fields):
            return True
        return PacketProcessor._norm_mac(info.get("mac")) == PacketProcessor._norm_mac(needle)

    def _configured_interface(self) -> str:
        return (
            os.environ.get("NHIDS_DETECTION_INTERFACE", "").strip()
            or str(self._capture_policy.get("detection_interface") or "").strip()
        )

    def _configured_mac(self) -> str:
        return (
            os.environ.get("NHIDS_DETECTION_INTERFACE_MAC", "").strip()
            or str(self._capture_policy.get("detection_interface_mac") or "").strip()
        )

    def _live_interfaces(self) -> list:
        """Interfaces eligible for "All Interfaces" mode: currently up and
        not loopback (loopback rarely carries anything a network IDS cares
        about, and including it would silently pull in unrelated local-only
        traffic every time)."""
        return [i for i in self.get_interfaces() if i.get("up") and i.get("type") != "loopback"]

    def _resolve_capture_interface(self, requested: str | None):
        self._capture_policy = self._load_capture_policy()
        requested = str(requested or "").strip()

        if requested == ALL_INTERFACES_SENTINEL:
            live = self._live_interfaces()
            if not live:
                return None, "No live (up) network interfaces were found to capture on."
            return [i["name"] for i in live], None

        configured = self._configured_interface()

        if not requested and configured:
            requested = configured

        if not requested:
            return None, (
                "No detection interface selected. Auto-detect is disabled; "
                "choose the dedicated SPAN/TAP or promiscuous sensor adapter, "
                "or select All Interfaces."
            )

        if requested.lower() in {"auto", "default", "none"}:
            return None, (
                "Automatic/default capture interfaces are disabled for NHIDS. "
                "Select the exact detection interface, or choose All Interfaces."
            )

        interfaces = self.get_interfaces()
        match = next((i for i in interfaces if self._matches_interface(i, requested)), None)
        if match is None:
            known = ", ".join(i.get("display", i.get("name", "?")) for i in interfaces[:6])
            suffix = f" Known interfaces: {known}" if known else " No capture interfaces were found."
            return None, f"Configured detection interface was not found: {requested}.{suffix}"

        expected_mac = self._configured_mac()
        if expected_mac:
            actual_mac = match.get("mac", "")
            if not actual_mac or self._norm_mac(actual_mac) != self._norm_mac(expected_mac):
                return None, (
                    "Detection interface MAC verification failed. "
                    f"Expected {expected_mac}, found {actual_mac or 'unknown'}."
                )

        if self._capture_policy.get("require_no_ip") and match.get("has_ip"):
            return None, (
                "Detection interface has an IP address. Remove IPv4/IPv6 from the "
                "SPAN/TAP adapter or disable require_no_ip in models/engine_config.json."
            )

        if self._capture_policy.get("block_default_route_interface") and match.get("is_default"):
            return None, (
                "The selected interface is the default route/management adapter. "
                "Use a dedicated monitoring adapter or disable block_default_route_interface."
            )

        if match.get("is_default"):
            logger.warning("Selected capture interface is the default route adapter: %s", match.get("display"))
        if match.get("has_ip"):
            logger.warning("Selected capture interface has an IP address: %s", match.get("display"))

        return match.get("name"), None

    def _display_for_interface(self, interface: str) -> str:
        for info in self.get_interfaces():
            if self._matches_interface(info, interface):
                return info.get("display") or info.get("friendly_name") or info.get("name") or interface
        return interface

    def _short_display_for_interface(self, interface: str) -> str:
        for info in self.get_interfaces():
            if self._matches_interface(info, interface):
                return info.get("friendly_name") or info.get("name") or interface
        return interface

    def _display_for_capture_target(self, interface) -> str:
        if isinstance(interface, list):
            names = [self._short_display_for_interface(i) for i in interface]
            shown = names[:4]
            more = f" +{len(names) - 4} more" if len(names) > 4 else ""
            return f"All Interfaces ({len(names)} live: {', '.join(shown)}{more})"
        return self._display_for_interface(interface)

    def start_capture(self, interface: str = None, bpf_filter: str = None):
        if self._capturing:
            return True

        interface, error = self._resolve_capture_interface(interface)
        if error:
            logger.error(error)
            self.capture_error.emit(error)
            return False

        if bpf_filter:
            self._bpf_filter = bpf_filter
        self._ui_packets_per_second = self._configured_ui_packet_rate()
        self._ui_emit_interval = 1.0 / max(1, self._ui_packets_per_second)
        self._last_ui_emit = 0.0
        self._interface = interface
        self._stop_event.clear()
        with self._stats_lock:
            self._stats = {
                "session_packets": 0,
                "session_bytes": 0,
                "tcp_packets": 0,
                "udp_packets": 0,
                "icmp_packets": 0,
                "other_packets": 0,
                "pps": 0,
                "dropped": 0,
                "ui_sampled": 0,
                "start_time": time.time(),
                "duration": 0,
            }
            self._pkt_count_window = deque()
            self._recent_packets.clear()
        self._capturing = True
        iface_name = self._display_for_capture_target(interface)
        self.capture_started.emit(iface_name)
        logger.info("Capture started on %s", iface_name)

        from scapy.all import AsyncSniffer
        self._sniffer = AsyncSniffer(
            iface=self._interface,
            filter=self._bpf_filter,
            prn=self._handle_packet,
            store=False,
            promisc=True,
        )
        self._sniffer.start()

        self._thread = threading.Thread(target=self._capture_loop, daemon=True)
        self._thread.start()
        self._stats_thread = threading.Thread(target=self._stats_loop, daemon=True)
        self._stats_thread.start()
        return True

    def stop_capture(self):
        if not self._capturing:
            return
        self._stop_event.set()
        self._capturing = False
        # AsyncSniffer.stop() signals an internal control socket that unblocks
        # the sniffer's select() call immediately, regardless of whether any
        # traffic is currently arriving on the interface. The classic blocking
        # sniff(..., stop_filter=...) pattern this used to use only checks
        # stop_filter *after a packet is received* — on a quiet interface with
        # no traffic, that select() call never wakes up on its own, so Stop
        # Capture would silently do nothing until the next packet happened to
        # arrive (which, on an idle SPAN/TAP link, might be never).
        if self._sniffer is not None:
            try:
                self._sniffer.stop(join=False)
            except Exception as e:
                # Raises if the sniffer thread hasn't reached .running=True yet
                # (started microseconds ago) or already stopped on its own —
                # both harmless here, nothing left to signal.
                logger.debug("Sniffer stop error: %s", e)
        self.capture_stopped.emit()
        logger.info("Capture stopped. Total packets: %d", self.get_statistics().get("session_packets", 0))

    def _capture_loop(self):
        """Wait for the AsyncSniffer thread to exit (stopped or errored) and
        surface any failure (e.g. permission denied) to the UI."""
        set_current_thread_priority(THREAD_PRIORITY_BELOW_NORMAL)
        try:
            self._sniffer.join()
        except PermissionError:
            msg = "Permission denied - run as administrator/root for live capture"
            logger.error(msg)
            self._capturing = False
            self.capture_error.emit(msg)
            self.capture_stopped.emit()
        except Exception as e:
            msg = f"Capture error: {e}"
            logger.error(msg)
            self._capturing = False
            self.capture_error.emit(msg)
            self.capture_stopped.emit()

    def _handle_packet(self, pkt):
        try:
            from scapy.layers.inet import IP, TCP, UDP, ICMP
            try:
                from scapy.layers.inet6 import IPv6
            except Exception:
                IPv6 = None

            now = time.time()
            # pkt.wirelen is the captured length scapy/libpcap already recorded.
            # len(pkt) instead calls Packet.__len__(), which rebuilds the whole
            # packet into bytes by re-serializing every layer — at flood packet
            # rates (tens of thousands of pkts/sec) that re-serialization is
            # the dominant CPU cost in this thread and is what starves the Qt
            # main thread (GIL contention) into "Not Responding".
            pkt_len = getattr(pkt, "wirelen", None) or len(pkt)

            proto = "Other"
            proto_key = "other_packets"
            if pkt.haslayer(TCP):
                proto = "TCP"
                proto_key = "tcp_packets"
            elif pkt.haslayer(UDP):
                proto = "UDP"
                proto_key = "udp_packets"
            elif pkt.haslayer(ICMP):
                proto = "ICMP"
                proto_key = "icmp_packets"

            with self._stats_lock:
                self._stats["session_packets"] += 1
                pkt_num = self._stats["session_packets"]
                self._stats["session_bytes"] += pkt_len
                self._stats[proto_key] += 1
                self._pkt_count_window.append(now)

            try:
                self._buffer.put_nowait(pkt)
            except queue.Full:
                with self._stats_lock:
                    self._stats["dropped"] += 1

            if now - self._last_ui_emit < self._ui_emit_interval:
                return
            self._last_ui_emit = now

            info = {
                "num": pkt_num,
                "time": datetime.now().strftime("%H:%M:%S.%f")[:-3],
                "src": "N/A",
                "dst": "N/A",
                "proto": proto,
                "length": pkt_len,
                "info": "",
            }

            if pkt.haslayer(IP):
                ip = pkt[IP]
                info["src"] = ip.src
                info["dst"] = ip.dst
                is_ipv6 = False
            elif IPv6 is not None and pkt.haslayer(IPv6):
                ip = pkt[IPv6]
                info["src"] = ip.src
                info["dst"] = ip.dst
                is_ipv6 = True
            else:
                is_ipv6 = False

            def endpoint_with_port(addr, port):
                if is_ipv6 and ":" in addr:
                    return f"[{addr}]:{port}"
                return f"{addr}:{port}"

            if info["src"] != "N/A":
                if pkt.haslayer(TCP):
                    tcp = pkt[TCP]
                    info["src"] = endpoint_with_port(info["src"], tcp.sport)
                    info["dst"] = endpoint_with_port(info["dst"], tcp.dport)
                    flags = []
                    if tcp.flags & 0x02:
                        flags.append("SYN")
                    if tcp.flags & 0x10:
                        flags.append("ACK")
                    if tcp.flags & 0x01:
                        flags.append("FIN")
                    if tcp.flags & 0x04:
                        flags.append("RST")
                    if tcp.flags & 0x08:
                        flags.append("PSH")
                    info["info"] = " ".join(flags) if flags else "DATA"
                elif pkt.haslayer(UDP):
                    udp = pkt[UDP]
                    info["src"] = endpoint_with_port(info["src"], udp.sport)
                    info["dst"] = endpoint_with_port(info["dst"], udp.dport)
                    info["info"] = f"Len={udp.len}"
                elif pkt.haslayer(ICMP):
                    info["info"] = f"Type={pkt[ICMP].type}"

            self._recent_packets.appendleft(info)

            with self._stats_lock:
                self._stats["ui_sampled"] += 1
            self.packet_received.emit(info)
        except Exception as e:
            logger.debug("Packet handle error: %s", e)

    def _stats_loop(self):
        set_current_thread_priority(THREAD_PRIORITY_BELOW_NORMAL)
        while self._capturing and not self._stop_event.is_set():
            now = time.time()
            with self._stats_lock:
                while self._pkt_count_window and now - self._pkt_count_window[0] > 1.0:
                    self._pkt_count_window.popleft()
                self._stats["pps"] = len(self._pkt_count_window)
                if self._stats["start_time"]:
                    self._stats["duration"] = int(now - self._stats["start_time"])
                stats = dict(self._stats)
            self.stats_updated.emit(stats)
            time.sleep(0.5)

    def get_packet(self, timeout: float = 0.1):
        try:
            return self._buffer.get(timeout=timeout)
        except queue.Empty:
            return None

    def get_recent_packets(self):
        return list(self._recent_packets)[:200]

    def get_statistics(self):
        with self._stats_lock:
            return dict(self._stats)

    def is_capturing(self):
        return self._capturing

    @property
    def buffer_size(self) -> int:
        return self._buffer_size

    def set_buffer_size(self, size: int):
        """Resize the packet buffer (takes effect immediately when idle)."""
        self._buffer_size = max(1000, int(size))
        if not self._capturing:
            self._buffer = queue.Queue(maxsize=self._buffer_size)

    @staticmethod
    def get_interfaces():
        try:
            from scapy.all import get_if_addr, get_if_hwaddr, get_if_list
            import psutil

            policy = PacketProcessor._load_capture_policy()
            configured = (
                os.environ.get("NHIDS_DETECTION_INTERFACE", "").strip()
                or str(policy.get("detection_interface") or "").strip()
            )
            configured_mac = (
                os.environ.get("NHIDS_DETECTION_INTERFACE_MAC", "").strip()
                or str(policy.get("detection_interface_mac") or "").strip()
            )

            friendly = {}
            try:
                import winreg

                reg_path = "SYSTEM\\CurrentControlSet\\Control\\Network"
                key = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, reg_path)
                i = 0
                while True:
                    try:
                        guid = winreg.EnumKey(key, i)
                        try:
                            sub = winreg.OpenKey(key, guid + "\\Connection")
                            fname = winreg.QueryValueEx(sub, "Name")[0]
                            friendly[guid.upper()] = fname
                        except Exception:
                            pass
                        i += 1
                    except OSError:
                        break
            except Exception:
                pass

            default_ip = None
            try:
                s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                s.connect(("8.8.8.8", 80))
                default_ip = s.getsockname()[0]
                s.close()
            except Exception:
                pass

            nic_addrs = psutil.net_if_addrs()
            nic_stats = psutil.net_if_stats()
            link_family = getattr(psutil, "AF_LINK", None)

            def psutil_details(name):
                addrs = nic_addrs.get(name, [])
                ipv4 = None
                ipv6 = None
                mac = None
                for addr in addrs:
                    if addr.family == socket.AF_INET and addr.address:
                        ipv4 = addr.address
                    elif addr.family == socket.AF_INET6 and addr.address:
                        ipv6 = addr.address.split("%", 1)[0]
                    elif link_family is not None and addr.family == link_family and addr.address:
                        mac = addr.address
                stat = nic_stats.get(name)
                return ipv4, ipv6, mac, bool(stat.isup) if stat else True

            def classify(fname, dev):
                label = fname or dev or "Network Interface"
                fl = label.lower()
                if any(k in fl for k in ["loopback", "lo"]):
                    return "Loopback", "loopback"
                if any(k in fl for k in ["wi-fi", "wifi", "wireless", "wlan", "802.11"]):
                    return "Wi-Fi", "wifi"
                if any(k in fl for k in ["ethernet", "local area", "lan", "realtek", "intel(r) ethernet"]):
                    return "Ethernet", "ethernet"
                if any(k in fl for k in ["vmware", "virtualbox", "hyper-v", "vethernet", "vlan", "virtual"]):
                    return "Virtual", "virtual"
                if any(k in fl for k in ["vpn", "tunnel", "tap", "tun", "nordvpn", "openvpn", "wireguard"]):
                    return "VPN", "vpn"
                if "bluetooth" in fl:
                    return "Bluetooth", "bluetooth"
                return label, "other"

            ifaces = []
            for dev in get_if_list():
                m = re.search(r"{([^}]+)}", dev)
                fname = friendly.get(m.group(1).upper()) if m else None

                nic_key = fname if fname in nic_addrs else dev if dev in nic_addrs else None
                ipv4, ipv6, psutil_mac, is_up = psutil_details(nic_key) if nic_key else (None, None, None, True)

                try:
                    scapy_addr = get_if_addr(dev)
                except Exception:
                    scapy_addr = "0.0.0.0"
                if not ipv4 and scapy_addr not in ("0.0.0.0", "N/A", "", "127.0.0.1"):
                    ipv4 = scapy_addr

                try:
                    scapy_mac = get_if_hwaddr(dev)
                except Exception:
                    scapy_mac = ""
                mac = psutil_mac or scapy_mac or ""

                label, itype = classify(fname, dev)
                valid_ipv4 = bool(ipv4 and ipv4 not in ("0.0.0.0", "N/A", "", "127.0.0.1"))
                valid_ipv6 = bool(ipv6 and ipv6 not in ("::", "::1"))
                is_loopback = itype == "loopback" or (ipv4 or "") == "127.0.0.1"
                has_ip = bool(valid_ipv4 or (valid_ipv6 and not is_loopback))
                is_default = bool(default_ip and ipv4 == default_ip)
                addr = ipv4 or ipv6 or ("127.0.0.1" if is_loopback else "No IP")
                is_monitor_candidate = bool(is_up and not has_ip and not is_loopback)

                parts = [label]
                if fname and label != fname:
                    parts.append(fname)
                parts.append(f"({addr})" if has_ip or is_loopback else "(No IP)")
                if is_monitor_candidate:
                    parts.append("[monitor candidate]")
                if is_default:
                    parts.append("[default route]")

                info = {
                    "name": dev,
                    "friendly_name": fname or "",
                    "addr": addr,
                    "ipv4": ipv4 or "",
                    "ipv6": ipv6 or "",
                    "mac": mac,
                    "display": " ".join(parts),
                    "up": is_up,
                    "has_ip": has_ip,
                    "is_main": has_ip,
                    "type": itype,
                    "is_default": is_default,
                    "is_monitor_candidate": is_monitor_candidate,
                    "configured": False,
                }

                info["configured"] = (
                    PacketProcessor._matches_interface(info, configured)
                    or (
                        bool(configured_mac)
                        and PacketProcessor._norm_mac(info.get("mac"))
                        == PacketProcessor._norm_mac(configured_mac)
                    )
                )
                if info["configured"]:
                    info["display"] += " [configured]"

                ifaces.append(info)

            type_order = {
                "ethernet": 0,
                "wifi": 1,
                "vpn": 2,
                "virtual": 3,
                "other": 4,
                "bluetooth": 5,
                "loopback": 6,
            }

            def sort_key(x):
                if x.get("configured"):
                    return (0, 0, x.get("display", ""))
                if x.get("is_monitor_candidate"):
                    return (1, type_order.get(x.get("type", "other"), 4), x.get("display", ""))
                if x.get("is_default"):
                    return (5, type_order.get(x.get("type", "other"), 4), x.get("display", ""))
                if x.get("type") == "loopback":
                    return (9, 0, x.get("display", ""))
                return (2, type_order.get(x.get("type", "other"), 4), x.get("display", ""))

            ifaces.sort(key=sort_key)
            return ifaces

        except Exception as e:
            logger.warning("Could not list interfaces: %s", e)
            return []


_instance = None


def get_packet_processor() -> PacketProcessor:
    global _instance
    if _instance is None:
        _instance = PacketProcessor()
    return _instance
