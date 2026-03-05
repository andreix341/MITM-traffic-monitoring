from __future__ import annotations

import socket
import struct
import subprocess
import fcntl
import os
import re
import time
from collections import deque
from typing import Optional

from scapy.all import ARP, Ether, srp, get_if_addr, get_if_hwaddr, get_if_list

try:
    from mac_vendor_lookup import MacLookup, BaseMacLookup

    _mac_lookup = MacLookup()
    BaseMacLookup.cache_path = os.path.join(
        os.path.expanduser("~"), ".cache", "mac-vendors"
    )
    _VENDOR_AVAILABLE = True
except Exception:
    _mac_lookup = None
    _VENDOR_AVAILABLE = False


def list_interfaces() -> list[str]:
    return [i for i in get_if_list() if i != "lo"]


def auto_detect_interface() -> str:
    ifaces = list_interfaces()
    for pattern in (r"^eth", r"^ens", r"^enp", r"^eno", r"^em"):
        for iface in ifaces:
            if re.match(pattern, iface):
                return iface
    for pattern in (r"^wlan", r"^wlp"):
        for iface in ifaces:
            if re.match(pattern, iface):
                return iface
    if ifaces:
        return ifaces[0]
    raise RuntimeError("No usable network interface found. Exiting.")


def get_own_ip(iface: str) -> str:
    try:
        return get_if_addr(iface)
    except Exception as exc:
        raise RuntimeError(f"Cannot get IP for {iface}: {exc}") from exc


def get_own_mac(iface: str) -> str:
    try:
        return get_if_hwaddr(iface).lower()
    except Exception as exc:
        raise RuntimeError(f"Cannot get MAC for {iface}: {exc}") from exc


def get_default_gateway() -> str:
    try:
        with open("/proc/net/route") as fh:
            for line in fh:
                parts = line.strip().split()
                if len(parts) < 3:
                    continue
                if parts[1] == "00000000":
                    gw_hex = parts[2]
                    gw_int = int(gw_hex, 16)
                    return socket.inet_ntoa(struct.pack("<I", gw_int))
    except FileNotFoundError:
        pass

    result = subprocess.run(
        ["ip", "route", "show", "default"], capture_output=True, text=True, timeout=5
    )
    match = re.search(r"default via (\d+\.\d+\.\d+\.\d+)", result.stdout)
    if match:
        return match.group(1)

    raise RuntimeError("Could not determine default gateway.")


def get_subnet(iface: str) -> str:
    result = subprocess.run(
        ["ip", "addr", "show", iface], capture_output=True, text=True, timeout=5
    )
    match = re.search(r"inet (\d+\.\d+\.\d+\.\d+/\d+)", result.stdout)
    if match:
        cidr = match.group(1)
        ip_part, prefix = cidr.split("/")
        ip_int = struct.unpack("!I", socket.inet_aton(ip_part))[0]
        mask = (0xFFFFFFFF << (32 - int(prefix))) & 0xFFFFFFFF
        net_int = ip_int & mask
        net_ip = socket.inet_ntoa(struct.pack("!I", net_int))
        return f"{net_ip}/{prefix}"
    raise RuntimeError(f"Could not determine subnet for {iface}.")


def arp_scan(subnet: str, iface: str, timeout: float = 2.0) -> dict[str, str]:
    ans, _ = srp(
        Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=subnet),
        iface=iface,
        timeout=timeout,
        verbose=False,
        retry=1,
    )
    devices: dict[str, str] = {}
    for sent, received in ans:
        ip = received.psrc
        mac = received.hwsrc.lower()
        devices[ip] = mac
    return devices


def lookup_vendor(mac: str) -> str:
    if not _VENDOR_AVAILABLE or _mac_lookup is None:
        return ""
    try:
        return _mac_lookup.lookup(mac)
    except Exception:
        return ""


_IP_FORWARD_PATH = "/proc/sys/net/ipv4/ip_forward"


def enable_ip_forwarding() -> None:
    try:
        with open(_IP_FORWARD_PATH, "w") as fh:
            fh.write("1\n")
    except PermissionError as exc:
        raise RuntimeError(
            "Cannot enable IP forwarding – are you running as root?"
        ) from exc


def disable_ip_forwarding() -> None:
    try:
        with open(_IP_FORWARD_PATH, "w") as fh:
            fh.write("0\n")
    except Exception:
        pass


def ip_forwarding_status() -> bool:
    try:
        with open(_IP_FORWARD_PATH) as fh:
            return fh.read().strip() == "1"
    except Exception:
        return False


class RingBuffer:
    def __init__(self, maxlen: int = 200) -> None:
        self._buf: deque = deque(maxlen=maxlen)

    def append(self, item) -> None:
        self._buf.append(item)

    def snapshot(self) -> list:
        return list(self._buf)



def fmt_bytes(n: int) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024:
            return f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} TB"


def fmt_mac(mac: str) -> str:
    clean = mac.replace("-", ":").lower()
    return clean


def is_private_ip(ip: str) -> bool:
    try:
        packed = struct.unpack("!I", socket.inet_aton(ip))[0]
        for net, mask in (
            (0xC0A80000, 0xFFFF0000),
            (0xAC100000, 0xFFF00000),
            (0x0A000000, 0xFF000000),
            (0xA9FE0000, 0xFFFF0000),
        ):
            if (packed & mask) == net:
                return True
    except Exception:
        pass
    return False
