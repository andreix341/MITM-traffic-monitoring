
from __future__ import annotations

import time
import threading
from datetime import datetime
from typing import Optional

from rich.console import Console
from rich.live import Live
from rich.layout import Layout
from rich.table import Table
from rich.panel import Panel
from rich.text import Text
from rich.columns import Columns
from rich.align import Align
from rich import box
from rich.style import Style
from rich.rule import Rule
from rich.padding import Padding

from helpers import fmt_bytes, lookup_vendor, fmt_mac
from sniffer import PacketStats, PacketRecord, PROTO_COLORS


REFRESH_INTERVAL: float = 1.0
RECENT_PKT_COUNT: int = 28




def _proto_style(proto: str) -> str:
    return PROTO_COLORS.get(proto, PROTO_COLORS["OTHER"])


def _ts(ts: float) -> str:
    return datetime.fromtimestamp(ts).strftime("%H:%M:%S.%f")[:-3]


def _port_str(sport: Optional[int], dport: Optional[int]) -> str:
    if sport is None and dport is None:
        return ""
    return f":{sport}→:{dport}"




def _make_header() -> Panel:
    title = Text()
    title.append("👁  RouterEye", style="bold bright_cyan")
    title.append("  –  ", style="white")
    title.append("Live Network Monitor", style="bold white")
    title.append("  ·  ", style="dim white")
    title.append("MITM Active", style="bold red blink")

    warning = Text(
        "⚠  EDUCATIONAL USE ONLY  –  USE ONLY ON YOUR OWN NETWORK  ⚠",
        style="bold red",
        justify="center",
    )
    content = Align.center(title) 
    return Panel(
        Align.center(title),
        subtitle=Text(
            "⚠  EDUCATIONAL USE ONLY — ONLY ON YOUR OWN NETWORK  ⚠",
            style="bold red",
            justify="center",
        ),
        border_style="bright_cyan",
        padding=(0, 2),
    )


def _make_status(
    iface: str,
    own_ip: str,
    own_mac: str,
    gateway_ip: str,
    gateway_mac: str,
    spoof_active: bool,
    spoof_count: int,
    ip_fwd: bool,
    uptime: float,
    target_count: int,
) -> Panel:
    t = Text()
    t.append(f"  Iface: ", style="dim")
    t.append(f"{iface}", style="bold white")
    t.append(f"  │  Own: ", style="dim")
    t.append(f"{own_ip}", style="yellow")
    t.append(f" ({own_mac})", style="dim yellow")
    t.append(f"  │  GW: ", style="dim")
    t.append(f"{gateway_ip}", style="yellow")
    t.append(f" ({gateway_mac})", style="dim yellow")
    t.append(f"  │  Targets: ", style="dim")
    t.append(f"{target_count}", style="bold cyan")
    t.append(f"  │  ARP pkts: ", style="dim")
    t.append(f"{spoof_count}", style="cyan")
    t.append(f"  │  Spoof: ", style="dim")
    t.append("ON " if spoof_active else "OFF", style="bold green" if spoof_active else "bold red")
    t.append(f"  │  IP-fwd: ", style="dim")
    t.append("ON " if ip_fwd else "OFF", style="bold green" if ip_fwd else "bold red")
    t.append(f"  │  Up: ", style="dim")
    m, s = divmod(int(uptime), 60)
    h, m = divmod(m, 60)
    t.append(f"{h:02d}:{m:02d}:{s:02d}", style="white")
    return Panel(t, border_style="dim cyan", padding=(0, 0))


def _make_devices_table(devices: dict[str, str]) -> Table:
    tbl = Table(
        title="[bold cyan]📡 Discovered Devices[/]",
        box=box.SIMPLE_HEAVY,
        border_style="cyan",
        header_style="bold cyan",
        show_lines=False,
        min_width=52,
    )
    tbl.add_column("IP Address", style="yellow", no_wrap=True, width=16)
    tbl.add_column("MAC Address", style="dim white", width=20)
    tbl.add_column("Vendor", style="dim cyan", overflow="fold", max_width=24)

    for ip, mac in sorted(devices.items(), key=lambda x: x[0]):
        vendor = lookup_vendor(mac) or "Unknown"
        tbl.add_row(ip, fmt_mac(mac), vendor[:24])

    if not devices:
        tbl.add_row("[dim]–[/]", "[dim]–[/]", "[dim]scanning…[/]")
    return tbl


def _make_talkers_table(
    talkers: list[tuple[str, int, int]],
    bw_total: float,
) -> Table:
    tbl = Table(
        title="[bold green]🔥 Top Talkers[/]",
        box=box.SIMPLE_HEAVY,
        border_style="green",
        header_style="bold green",
        show_lines=False,
        min_width=52,
    )
    tbl.add_column("#", style="dim", width=3, justify="right")
    tbl.add_column("IP Address", style="yellow", width=16)
    tbl.add_column("Bytes", style="cyan", justify="right", width=10)
    tbl.add_column("Pkts", style="dim cyan", justify="right", width=7)
    tbl.add_column("Share", style="green", justify="right", width=8)

    total_bytes = sum(b for _, b, _ in talkers) or 1
    for rank, (ip, bts, pkts) in enumerate(talkers[:10], 1):
        share = bts / total_bytes * 100
        bar = "█" * max(1, int(share / 10)) + "░" * (10 - max(1, int(share / 10)))
        tbl.add_row(
            str(rank),
            ip,
            fmt_bytes(bts),
            str(pkts),
            f"{share:5.1f}%",
        )
    if not talkers:
        tbl.add_row("–", "[dim]waiting…[/]", "–", "–", "–")
    return tbl


def _make_packet_log(records: list[PacketRecord]) -> Table:
    tbl = Table(
        title="[bold white]📦 Live Packet Log[/]",
        box=box.SIMPLE,
        border_style="dim white",
        header_style="bold white",
        show_lines=False,
        expand=True,
    )
    tbl.add_column("Time", style="dim", width=12, no_wrap=True)
    tbl.add_column("Proto", width=7, no_wrap=True)
    tbl.add_column("Source", style="yellow", width=21, no_wrap=True)
    tbl.add_column("Destination", style="bright_yellow", width=21, no_wrap=True)
    tbl.add_column("Size", justify="right", width=8, no_wrap=True)
    tbl.add_column("Info", overflow="fold")

    for rec in reversed(records[-RECENT_PKT_COUNT:]):
        proto_color = _proto_style(rec.proto)
        proto_text = Text(rec.proto, style=f"bold {proto_color}")

        src = rec.src_ip
        dst = rec.dst_ip
        if rec.sport is not None:
            src += f":{rec.sport}"
        if rec.dport is not None:
            dst += f":{rec.dport}"

        info = rec.info
        pub_tag = ""
        if rec.is_public:
            pub_tag = " [bright_red]⬆PUBLIC[/]"

        size_text = Text(fmt_bytes(rec.size), style="dim cyan")

        tbl.add_row(
            _ts(rec.timestamp),
            proto_text,
            Text(src[:21], style="yellow"),
            Text(dst[:21], style="bright_yellow"),
            size_text,
            Text(info + pub_tag, overflow="fold"),
        )

    return tbl


def _make_footer(total_pkts: int, total_bytes: int, bw: float) -> Text:
    t = Text(justify="center")
    t.append("  Total packets: ", style="dim")
    t.append(f"{total_pkts:,}", style="bold white")
    t.append("  │  Total bytes: ", style="dim")
    t.append(fmt_bytes(total_bytes), style="bold white")
    t.append("  │  Bandwidth: ", style="dim")
    t.append(f"{fmt_bytes(int(bw))}/s", style="bold green")
    t.append("  │  Press ", style="dim")
    t.append("Ctrl+C", style="bold red")
    t.append(" to stop & restore ARP", style="dim")
    return t




class RouterEyeUI:

    def __init__(
        self,
        iface: str,
        own_ip: str,
        own_mac: str,
        gateway_ip: str,
        gateway_mac: str,
        stats: PacketStats,
        devices: dict[str, str],
        spoofer_ref=None,
        ip_fwd_fn=None,
    ) -> None:
        self.iface = iface
        self.own_ip = own_ip
        self.own_mac = own_mac
        self.gateway_ip = gateway_ip
        self.gateway_mac = gateway_mac
        self.stats = stats
        self.devices = devices
        self._spoofer = spoofer_ref
        self._ip_fwd_fn = ip_fwd_fn or (lambda: False)
        self._start_time = time.time()
        self._console = Console()
        self._live: Optional[Live] = None

    def _build_display(self):
        uptime = time.time() - self._start_time

        spoof_active = self._spoofer.active if self._spoofer else False
        spoof_count = self._spoofer.packets_sent if self._spoofer else 0
        ip_fwd = self._ip_fwd_fn()
        total_pkts, total_bytes = self.stats.snapshot_totals()
        talkers = self.stats.snapshot_top_talkers(10)
        recent = self.stats.snapshot_recent(RECENT_PKT_COUNT)
        bw = self.stats.snapshot_bandwidth()

        from rich.console import Group as RGroup

        header = _make_header()
        status = _make_status(
            iface=self.iface,
            own_ip=self.own_ip,
            own_mac=self.own_mac,
            gateway_ip=self.gateway_ip,
            gateway_mac=self.gateway_mac,
            spoof_active=spoof_active,
            spoof_count=spoof_count,
            ip_fwd=ip_fwd,
            uptime=uptime,
            target_count=len(self.devices),
        )

        devices_tbl = _make_devices_table(self.devices)
        talkers_tbl = _make_talkers_table(talkers, bw)
        mid_row = Columns([devices_tbl, talkers_tbl], equal=True, expand=True)

        pkt_log = _make_packet_log(recent)
        footer = Padding(_make_footer(total_pkts, total_bytes, bw), (0, 2))
        rule = Rule(style="dim cyan")

        return RGroup(header, status, rule, mid_row, rule, pkt_log, rule, footer)

    def run(self) -> None:
        with Live(
            self._build_display(),
            console=self._console,
            refresh_per_second=int(1 / REFRESH_INTERVAL),
            screen=False,
            vertical_overflow="visible",
        ) as live:
            self._live = live
            while not getattr(self, "_stopped", False):
                live.update(self._build_display())
                time.sleep(REFRESH_INTERVAL)

    def stop(self) -> None:
        self._stopped = True
