#!/usr/bin/env python3


from __future__ import annotations

import argparse
import logging
import os
import signal
import sys
import threading
import time

from rich.console import Console
from rich.panel import Panel
from rich.text import Text

from helpers import (
    auto_detect_interface,
    get_own_ip,
    get_own_mac,
    get_default_gateway,
    get_subnet,
    arp_scan,
    enable_ip_forwarding,
    disable_ip_forwarding,
    ip_forwarding_status,
    fmt_mac,
)
from mitm import ARPSpoofer, _get_mac_for_ip
from sniffer import PacketSniffer, PacketStats
from ui import RouterEyeUI

console = Console()


logging.basicConfig(
    level=logging.WARNING,
    format="%(asctime)s [%(name)s] %(levelname)s: %(message)s",
)
logger = logging.getLogger("routereye.main")



def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="routereye",
        description=(
            "RouterEye — LAN traffic monitor with optional ARP MITM.\n\n"
            "⚠  ETHICAL USE WARNING:\n"
            "   This tool performs ARP spoofing. Using it on networks you do\n"
            "   not own or have explicit written permission to test is ILLEGAL.\n"
            "   The author assumes zero responsibility for misuse."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "-i",
        "--interface",
        metavar="IFACE",
        help="Network interface to use (default: auto-detect)",
    )
    parser.add_argument(
        "-t",
        "--target",
        metavar="IP[,IP,…]",
        help="Comma-separated target IPs to MITM (default: whole subnet)",
    )
    parser.add_argument(
        "--no-spoof",
        action="store_true",
        help="Sniff-only mode — no ARP spoofing (passive monitoring)",
    )
    parser.add_argument(
        "--pcap",
        metavar="FILE",
        help="Also write captured packets to a .pcap file",
    )
    parser.add_argument(
        "--scan-timeout",
        type=float,
        default=2.0,
        metavar="SECS",
        help="ARP scan timeout in seconds (default: 2.0)",
    )
    parser.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="Enable verbose debug logging to stderr",
    )
    return parser

def print_warning_banner() -> None:
    warning = Text(justify="center")
    warning.append(
        "\n  ██████╗  ██████╗ ██╗   ██╗████████╗███████╗██████╗     ███████╗██╗   ██╗███████╗\n",
        style="bright_cyan",
    )
    warning.append(
        "  ██╔══██╗██╔═══██╗██║   ██║╚══██╔══╝██╔════╝██╔══██╗    ██╔════╝╚██╗ ██╔╝██╔════╝\n",
        style="bright_cyan",
    )
    warning.append(
        "  ██████╔╝██║   ██║██║   ██║   ██║   █████╗  ██████╔╝    █████╗   ╚████╔╝ █████╗  \n",
        style="cyan",
    )
    warning.append(
        "  ██╔══██╗██║   ██║██║   ██║   ██║   ██╔══╝  ██╔══██╗    ██╔══╝    ╚██╔╝  ██╔══╝  \n",
        style="cyan",
    )
    warning.append(
        "  ██║  ██║╚██████╔╝╚██████╔╝   ██║   ███████╗██║  ██║    ███████╗   ██║   ███████╗\n",
        style="dim cyan",
    )
    warning.append(
        "  ╚═╝  ╚═╝ ╚═════╝  ╚═════╝    ╚═╝   ╚══════╝╚═╝  ╚═╝    ╚══════╝   ╚═╝   ╚══════╝\n",
        style="dim cyan",
    )
    warning.append(
        "\n                    LAN Traffic Monitor with ARP MITM Engine\n",
        style="bold white",
    )
    warning.append(
        "                    github.com/yourhandle/routereye  •  v1.0.0\n",
        style="dim white",
    )

    legal = Text(justify="center")
    legal.append(
        "\n  ⛔  WARNING: THIS TOOL PERFORMS ARP SPOOFING (MAN-IN-THE-MIDDLE)  ⛔\n",
        style="bold red",
    )
    legal.append(
        "  Using it on networks you do not own or have EXPLICIT WRITTEN PERMISSION\n"
        "  to test is ILLEGAL under the Computer Fraud and Abuse Act (US), Computer\n"
        "  Misuse Act (UK), and equivalent laws worldwide. Educational purposes only.\n",
        style="red",
    )

    console.print(Panel(warning + legal, border_style="red", padding=(1, 4)))
    time.sleep(1)


class RouterEye:
    def __init__(self, args: argparse.Namespace) -> None:
        self.args = args
        self.spoofer: ARPSpoofer | None = None
        self.sniffer: PacketSniffer | None = None
        self.ui: RouterEyeUI | None = None
        self._ui_thread: threading.Thread | None = None
        self._shutting_down = False

        self.iface: str = ""
        self.own_ip: str = ""
        self.own_mac: str = ""
        self.gateway_ip: str = ""
        self.gateway_mac: str = ""
        self.subnet: str = ""
        self.devices: dict[str, str] = {}
        self.stats: PacketStats | None = None

    def run(self) -> None:
        self._setup()
        try:
            self._start_sniffer()
            if not self.args.no_spoof:
                self._start_spoofer()
            self._start_ui()
        except KeyboardInterrupt:
            pass
        finally:
            self.shutdown()

    def _setup(self) -> None:
        if self.args.interface:
            self.iface = self.args.interface
        else:
            console.print("[cyan]→ Auto-detecting interface…[/]")
            self.iface = auto_detect_interface()

        console.print(f"[green]✓ Interface:[/] [bold]{self.iface}[/]")

        self.own_ip = get_own_ip(self.iface)
        self.own_mac = get_own_mac(self.iface)
        console.print(f"[green]✓ Own IP:[/] {self.own_ip}  MAC: {self.own_mac}")

        self.gateway_ip = get_default_gateway()
        console.print(f"[green]✓ Gateway:[/] {self.gateway_ip}")

        self.subnet = get_subnet(self.iface)
        console.print(f"[green]✓ Subnet:[/] {self.subnet}")

        console.print("[cyan]→ Resolving gateway MAC…[/]")
        gw_mac = _get_mac_for_ip(self.gateway_ip, self.iface)
        if gw_mac is None:
            console.print(
                f"[red]✗ Could not resolve MAC for gateway {self.gateway_ip}. "
                "Check connectivity.[/]"
            )
            sys.exit(1)
        self.gateway_mac = gw_mac
        console.print(f"[green]✓ Gateway MAC:[/] {self.gateway_mac}")

        if self.args.target:
            raw_targets = [ip.strip() for ip in self.args.target.split(",")]
            console.print(
                f"[cyan]→ Resolving {len(raw_targets)} specified target(s)…[/]"
            )
            for ip in raw_targets:
                mac = _get_mac_for_ip(ip, self.iface)
                if mac:
                    self.devices[ip] = mac
                    console.print(f"  [green]+[/] {ip} → {mac}")
                else:
                    console.print(f"  [yellow]?[/] {ip} → MAC not found, skipping")
        else:
            console.print(f"[cyan]→ ARP scanning {self.subnet}…[/]")
            found = arp_scan(self.subnet, self.iface, timeout=self.args.scan_timeout)
            for ip, mac in found.items():
                if ip != self.own_ip and ip != self.gateway_ip:
                    self.devices[ip] = mac
            console.print(
                f"[green]✓ Found {len(self.devices)} device(s) "
                f"(excl. self & gateway)[/]"
            )

        if not self.devices:
            console.print(
                "[yellow]⚠ No targets found. Continuing in passive sniff mode.[/]"
            )

        if not self.args.no_spoof:
            try:
                enable_ip_forwarding()
                console.print("[green]✓ IP forwarding enabled[/]")
            except RuntimeError as exc:
                console.print(f"[red]✗ {exc}[/]")
                sys.exit(1)

    def _start_sniffer(self) -> None:
        self.stats = PacketStats(pcap_path=self.args.pcap)
        self.sniffer = PacketSniffer(
            iface=self.iface,
            stats=self.stats,
            own_ip=self.own_ip,
        )
        self.sniffer.start()
        if self.args.pcap:
            console.print(f"[green]✓ Saving capture to:[/] {self.args.pcap}")

    def _start_spoofer(self) -> None:
        if not self.devices:
            return
        self.spoofer = ARPSpoofer(
            iface=self.iface,
            gateway_ip=self.gateway_ip,
            gateway_mac=self.gateway_mac,
            targets=self.devices,
            own_mac=self.own_mac,
        )
        self.spoofer.start()
        console.print(
            f"[green]✓ ARP spoofer active — targeting "
            f"[bold]{len(self.devices)}[/bold] device(s)[/]"
        )

    def _start_ui(self) -> None:
        assert self.stats is not None
        self.ui = RouterEyeUI(
            iface=self.iface,
            own_ip=self.own_ip,
            own_mac=self.own_mac,
            gateway_ip=self.gateway_ip,
            gateway_mac=self.gateway_mac,
            stats=self.stats,
            devices=self.devices,
            spoofer_ref=self.spoofer,
            ip_fwd_fn=ip_forwarding_status,
        )
        console.print("[dim]Starting UI… (Ctrl+C to stop)[/]\n")
        time.sleep(0.5)
        try:
            self.ui.run()
        except KeyboardInterrupt:
            pass

    def shutdown(self) -> None:
        if self._shutting_down:
            return
        self._shutting_down = True

        console.print("\n[yellow]⏸  Shutting down RouterEye…[/]")

        if self.ui:
            self.ui.stop()

        if self.sniffer:
            console.print("[cyan]→ Stopping sniffer…[/]")
            self.sniffer.stop()

        if self.spoofer and self.spoofer.active:
            console.print("[cyan]→ Stopping ARP spoofer…[/]")
            self.spoofer.stop()
            console.print(
                "[cyan]→ Restoring ARP tables (×5 gratuitous ARPs per target)…[/]"
            )
            self.spoofer.restore_all()

        disable_ip_forwarding()
        console.print("[green]✓ IP forwarding disabled[/]")

        if self.stats:
            total_pkts, total_bytes = self.stats.snapshot_totals()
            from helpers import fmt_bytes

            console.print(
                f"\n[bold white]Session summary:[/]\n"
                f"  Packets captured : [bold cyan]{total_pkts:,}[/]\n"
                f"  Bytes captured   : [bold cyan]{fmt_bytes(total_bytes)}[/]"
            )
            if self.args.pcap:
                console.print(f"  PCAP saved to    : [bold cyan]{self.args.pcap}[/]")

        console.print("\n[bold green]✅  Network restored. Goodbye.[/]\n")



def main() -> None:
    parser = build_parser()
    args = parser.parse_args()

    if args.verbose:
        logging.getLogger("routereye").setLevel(logging.DEBUG)

    if os.geteuid() != 0:
        console.print(
            "[bold red]✗ RouterEye must be run as root (sudo python3 main.py)[/]"
        )
        sys.exit(1)

    print_warning_banner()

    app = RouterEye(args)

    def _sigterm(sig, frame):
        console.print("\n[yellow]SIGTERM received[/]")
        app.shutdown()
        sys.exit(0)

    signal.signal(signal.SIGTERM, _sigterm)

    app.run()


if __name__ == "__main__":
    main()
