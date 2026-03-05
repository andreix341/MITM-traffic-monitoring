
from __future__ import annotations

import threading
import time
import logging
from dataclasses import dataclass, field
from typing import Optional

from scapy.all import (
    sniff, IP, TCP, UDP, ICMP, ARP, DNS, DNSQR, Raw, Ether,
    wrpcap
)

from helpers import RingBuffer, fmt_bytes, is_private_ip

logger = logging.getLogger("routereye.sniffer")


PROTO_COLORS: dict[str, str] = {
    "TCP":   "green",
    "UDP":   "cyan",
    "DNS":   "yellow",
    "HTTP":  "bright_yellow",
    "ICMP":  "magenta",
    "ARP":   "blue",
    "OTHER": "white",
}



@dataclass
class PacketRecord:
    timestamp: float
    src_ip: str
    dst_ip: str
    proto: str
    size: int
    sport: Optional[int] = None
    dport: Optional[int] = None
    info: str = ""
    is_public: bool = False



class PacketStats:

    def __init__(self, pcap_path: Optional[str] = None, ring_size: int = 300) -> None:
        self._lock = threading.Lock()
        self.total_packets: int = 0
        self.total_bytes: int = 0
        self.per_ip_bytes: dict[str, int] = {}
        self.per_ip_packets: dict[str, int] = {}
        self.bw_window: list[tuple[float, int]] = []
        self.recent_packets: RingBuffer = RingBuffer(maxlen=ring_size)
        self.pcap_path = pcap_path
        self._pcap_buf: list = []
        self._pcap_flush_interval = 50


    def record(self, pkt_rec: PacketRecord, raw_pkt=None) -> None:
        with self._lock:
            self.total_packets += 1
            self.total_bytes += pkt_rec.size
            now = pkt_rec.timestamp

            for ip in (pkt_rec.src_ip, pkt_rec.dst_ip):
                if ip:
                    self.per_ip_bytes[ip] = self.per_ip_bytes.get(ip, 0) + pkt_rec.size
                    self.per_ip_packets[ip] = self.per_ip_packets.get(ip, 0) + 1

            self.bw_window.append((now, pkt_rec.size))
            cutoff = now - 12
            self.bw_window = [(t, b) for t, b in self.bw_window if t >= cutoff]

            self.recent_packets.append(pkt_rec)

            if raw_pkt is not None and self.pcap_path:
                self._pcap_buf.append(raw_pkt)
                if len(self._pcap_buf) >= self._pcap_flush_interval:
                    self._flush_pcap()

    def _flush_pcap(self) -> None:
        if self._pcap_buf and self.pcap_path:
            try:
                wrpcap(self.pcap_path, self._pcap_buf, append=True)
            except Exception as exc:
                logger.debug("pcap write error: %s", exc)
            self._pcap_buf.clear()

    def flush_pcap_final(self) -> None:
        with self._lock:
            self._flush_pcap()


    def snapshot_totals(self) -> tuple[int, int]:
        with self._lock:
            return self.total_packets, self.total_bytes

    def snapshot_top_talkers(self, n: int = 10) -> list[tuple[str, int, int]]:
        with self._lock:
            combined = [
                (ip, self.per_ip_bytes.get(ip, 0), self.per_ip_packets.get(ip, 0))
                for ip in self.per_ip_bytes
            ]
        return sorted(combined, key=lambda x: x[1], reverse=True)[:n]

    def snapshot_bandwidth(self) -> float:
        with self._lock:
            now = time.time()
            window = [(t, b) for t, b in self.bw_window if t >= now - 10]
        if not window:
            return 0.0
        span = max(now - window[0][0], 1.0)
        total = sum(b for _, b in window)
        return total / span

    def snapshot_recent(self, n: int = 30) -> list[PacketRecord]:
        buf = self.recent_packets.snapshot()
        return buf[-n:]



def _parse_packet(pkt, own_ip: str) -> Optional[PacketRecord]:
    ts = float(pkt.time)

    if ARP in pkt:
        arp = pkt[ARP]
        if arp.op in (1, 2):
            op = "who-has" if arp.op == 1 else "is-at"
            return PacketRecord(
                timestamp=ts,
                src_ip=arp.psrc,
                dst_ip=arp.pdst,
                proto="ARP",
                size=len(pkt),
                info=f"{op} {arp.pdst}",
            )
        return None

    if IP not in pkt:
        return None

    ip = pkt[IP]
    src_ip = ip.src
    dst_ip = ip.dst
    size = len(pkt)
    is_pub = not is_private_ip(src_ip) or not is_private_ip(dst_ip)

    if ICMP in pkt:
        return PacketRecord(
            timestamp=ts, src_ip=src_ip, dst_ip=dst_ip,
            proto="ICMP", size=size,
            info=f"type={pkt[ICMP].type}",
            is_public=is_pub,
        )

    if UDP in pkt:
        udp = pkt[UDP]
        sport, dport = udp.sport, udp.dport
        proto = "UDP"
        info = ""

        if DNS in pkt:
            proto = "DNS"
            dns = pkt[DNS]
            if dns.qr == 0 and DNSQR in pkt:
                try:
                    qname = pkt[DNSQR].qname
                    if isinstance(qname, bytes):
                        qname = qname.decode("utf-8", errors="replace").rstrip(".")
                    info = f"Q: {qname}"
                except Exception:
                    info = "DNS query"
            elif dns.qr == 1:
                info = f"DNS resp ({dns.ancount} ans)"

        return PacketRecord(
            timestamp=ts, src_ip=src_ip, dst_ip=dst_ip,
            proto=proto, size=size,
            sport=sport, dport=dport,
            info=info, is_public=is_pub,
        )

    if TCP in pkt:
        tcp = pkt[TCP]
        sport, dport = tcp.sport, tcp.dport
        proto = "TCP"
        info = ""

        if dport in (80, 8080) or sport in (80, 8080):
            proto = "HTTP"
            if Raw in pkt:
                try:
                    payload = pkt[Raw].load.decode("utf-8", errors="replace")
                    for line in payload.split("\r\n"):
                        if line.lower().startswith("host:"):
                            info = f"Host: {line[5:].strip()}"
                            break
                        if line.upper().startswith(("GET ", "POST ", "PUT ", "DELETE ")):
                            method, path, *_ = line.split(" ")
                            info = f"{method} {path[:60]}"
                except Exception:
                    pass

        elif dport == 443 or sport == 443:
            proto = "TLS"
            info = "HTTPS (encrypted)"

        elif dport in (22,):
            info = "SSH"
        elif dport in (21,):
            info = "FTP"
        elif dport in (25, 587, 465):
            info = "SMTP"
        elif dport in (143, 993):
            info = "IMAP"
        elif dport in (3389,):
            info = "RDP"

        return PacketRecord(
            timestamp=ts, src_ip=src_ip, dst_ip=dst_ip,
            proto=proto, size=size,
            sport=sport, dport=dport,
            info=info, is_public=is_pub,
        )

    return PacketRecord(
        timestamp=ts, src_ip=src_ip, dst_ip=dst_ip,
        proto="OTHER", size=size,
        info=f"proto={ip.proto}",
        is_public=is_pub,
    )



class PacketSniffer:

    def __init__(
        self,
        iface: str,
        stats: PacketStats,
        own_ip: str,
        bpf: str = "ip or arp",
    ) -> None:
        self.iface = iface
        self.stats = stats
        self.own_ip = own_ip
        self.bpf = bpf
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None

    def _callback(self, pkt) -> None:
        rec = _parse_packet(pkt, self.own_ip)
        if rec is not None:
            self.stats.record(rec, raw_pkt=pkt if self.stats.pcap_path else None)

    def _stop_filter(self, pkt) -> bool:
        return self._stop_event.is_set()

    def _run(self) -> None:
        sniff(
            iface=self.iface,
            filter=self.bpf,
            prn=self._callback,
            stop_filter=self._stop_filter,
            store=False,
        )

    def start(self) -> None:
        self._stop_event.clear()
        self._thread = threading.Thread(
            target=self._run,
            name="pkt-sniffer",
            daemon=True,
        )
        self._thread.start()
        logger.info("Sniffer started on %s (filter: %s)", self.iface, self.bpf)

    def stop(self) -> None:
        self._stop_event.set()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=5)
        self.stats.flush_pcap_final()
        logger.info("Sniffer stopped")
