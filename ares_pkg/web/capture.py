"""Optional local packet capture for the Ares web console.

Capture is opt-in and uses Scapy when installed. The web server remains usable
without Scapy; the UI reports the missing dependency or permission error.
"""
from __future__ import annotations

import threading
import time
from collections import Counter
from queue import Queue
from typing import Any, Dict, List, Optional


class CaptureManager:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.running = False
        self.interface: Optional[str] = None
        self.bpf = "ip"
        self.error: Optional[str] = None
        self.started_at: Optional[float] = None
        self.packets: List[Dict[str, Any]] = []
        self.edges: Counter[tuple[str, str, str]] = Counter()
        self.queue: Queue = Queue()
        self.stop_event = threading.Event()
        self.thread: Optional[threading.Thread] = None

    @staticmethod
    def interfaces() -> List[str]:
        try:
            from scapy.all import get_if_list
            return list(get_if_list())
        except Exception:
            return []

    def start(self, interface: Optional[str] = None, bpf: str = "ip", max_packets: int = 200) -> Dict[str, Any]:
        if self.running:
            return self.status()
        self.error = None
        self.interface = interface or None
        self.bpf = (bpf or "ip").strip()[:120]
        self.stop_event.clear()
        self.packets = []
        self.edges.clear()
        self.queue = Queue()
        self.started_at = time.time()
        self.running = True
        self.thread = threading.Thread(target=self._run, args=(max(25, min(max_packets, 1000)),), daemon=True)
        self.thread.start()
        return self.status()

    def stop(self) -> Dict[str, Any]:
        self.stop_event.set()
        self.running = False
        self.queue.put({"type": "status", "status": "stopped"})
        return self.status()

    def status(self) -> Dict[str, Any]:
        with self.lock:
            return {
                "running": self.running,
                "interface": self.interface or "default",
                "bpf": self.bpf,
                "error": self.error,
                "started_at": self.started_at,
                "packet_count": len(self.packets),
                "topology": self.topology(),
            }

    def snapshot(self) -> Dict[str, Any]:
        status = self.status()
        with self.lock:
            status["packets"] = list(self.packets[-200:])
        return status

    def topology(self, limit: int = 60) -> List[Dict[str, Any]]:
        total = sum(self.edges.values()) or 1
        return [
            {"source": src, "destination": dst, "protocol": proto, "packets": count, "share": round(count / total, 4)}
            for (src, dst, proto), count in self.edges.most_common(limit)
        ]

    def _run(self, max_packets: int) -> None:
        try:
            from scapy.all import IP, IPv6, TCP, UDP, ICMP, sniff
        except Exception as exc:
            with self.lock:
                self.error = "Packet capture unavailable: install scapy (pip install scapy)"
                self.running = False
            self.queue.put({"type": "error", "error": str(exc)})
            return

        captured = 0
        try:
            while not self.stop_event.is_set() and captured < max_packets:
                sniff(
                    iface=self.interface,
                    filter=self.bpf,
                    store=False,
                    timeout=1,
                    prn=lambda packet: self._record(packet, IP, IPv6, TCP, UDP, ICMP),
                )
                with self.lock:
                    captured = len(self.packets)
        except Exception as exc:
            with self.lock:
                self.error = f"Capture failed: {exc}"
            self.queue.put({"type": "error", "error": self.error})
        finally:
            self.running = False
            self.queue.put({"type": "status", "status": "stopped"})

    def _record(self, packet: Any, IP: Any, IPv6: Any, TCP: Any, UDP: Any, ICMP: Any) -> None:
        layer = packet.getlayer(IP) or packet.getlayer(IPv6)
        if layer is None:
            return
        src, dst = str(layer.src), str(layer.dst)
        if packet.haslayer(TCP):
            proto, sport, dport = "TCP", int(packet[TCP].sport), int(packet[TCP].dport)
        elif packet.haslayer(UDP):
            proto, sport, dport = "UDP", int(packet[UDP].sport), int(packet[UDP].dport)
        elif packet.haslayer(ICMP):
            proto, sport, dport = "ICMP", None, None
        else:
            proto, sport, dport = str(getattr(layer, "proto", "IP")), None, None
        item = {
            "time": time.time(), "timestamp": time.strftime("%H:%M:%S"), "source": src, "destination": dst,
            "protocol": proto, "source_port": sport, "destination_port": dport, "length": len(packet),
        }
        with self.lock:
            self.packets.append(item)
            self.packets = self.packets[-200:]
            self.edges[(src, dst, proto)] += 1
        self.queue.put({"type": "packet", "packet": item, "topology": self.topology(60)})
