# 👁 RouterEye

> **Real-time LAN traffic monitor with ARP MITM engine**  
> Built with Scapy + Rich · Python 3.10+ · Linux only

[![Python](https://img.shields.io/badge/python-3.10%2B-blue)]()
[![Platform](https://img.shields.io/badge/platform-Linux-brightgreen)]()
[![License](https://img.shields.io/badge/license-MIT-orange)]()
[![Ethics](https://img.shields.io/badge/use-authorised%20networks%20only-red)]()

---

## ⚠ Legal & Ethical Warning

> **ARP spoofing on networks you do not own or have explicit written permission
> to test is ILLEGAL** under the CFAA (US), Computer Misuse Act (UK), and
> equivalent laws worldwide. RouterEye is provided **for educational purposes
> and authorised penetration testing only**. The author assumes zero
> responsibility for misuse.

---

## What it does

RouterEye positions your Linux machine as a transparent **Man-in-the-Middle**
between every device on your LAN and the router, then displays all intercepted
traffic in a live, colour-coded terminal dashboard.

```
┌──────────────────────────────────────────────────────────────────────────────┐
│  👁  RouterEye  –  Live Network Monitor          ⚠ MITM Active              │
├──────────────────────────────────────────────────────────────────────────────┤
│  Iface: eth0  │  Own: 192.168.1.5  │  GW: 192.168.1.1  │  Targets: 8       │
├──────────────────────────────────────────────────────────────────────────────┤
│  📡 Discovered Devices          │  🔥 Top Talkers                           │
│  192.168.1.10  Samsung TV        │  #1  192.168.1.22   1.2 MB  88.4%       │
│  192.168.1.22  iPhone 15         │  #2  192.168.1.10    134 KB   9.8%      │
│  192.168.1.33  Raspberry Pi      │  …                                       │
├──────────────────────────────────────────────────────────────────────────────┤
│  📦 Live Packet Log                                                          │
│  12:34:01  DNS   192.168.1.22:51203  →  8.8.8.8:53      Q: api.spotify.com │
│  12:34:01  TLS   192.168.1.22:49801  →  104.18.x.x:443  HTTPS (encrypted)  │
│  12:34:02  DNS   192.168.1.10:54321  →  8.8.8.8:53      Q: samsung.com     │
├──────────────────────────────────────────────────────────────────────────────┤
│  Total: 4,821 pkts │ 3.4 MB │ BW: 48.2 KB/s │  Ctrl+C to stop & restore   │
└──────────────────────────────────────────────────────────────────────────────┘
```

---

## Features

| Feature | Details |
|---|---|
| Auto-discovery | Detects interface, gateway, subnet automatically |
| ARP scan | Finds all LAN devices via broadcast ARP |
| Bidirectional MITM | Poisons all targets **and** the gateway simultaneously |
| IP forwarding | Enabled automatically so traffic actually flows |
| Graceful restore | Sends 5× gratuitous ARPs on Ctrl+C to repair ARP caches |
| Real-time UI | Rich dashboard, updates every ~1 second |
| DNS decoding | Shows query hostnames from DNS packets |
| HTTP sniffing | Captures Host header / method from plaintext HTTP |
| Top talkers | Live bandwidth ranking by IP |
| PCAP export | Optionally write full capture to .pcap |
| Passive mode | `--no-spoof` for observation-only |

---

## Installation

```bash
# Clone
git clone https://github.com/yourhandle/routereye
cd routereye

# Or in a venv
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
```

---

## Usage

```bash
# Auto-detect everything, MITM whole subnet
sudo python3 main.py

# Specify interface
sudo python3 main.py -i wlan0

# Target specific devices only
sudo python3 main.py -t 192.168.1.42,192.168.1.55

# Passive sniff only (no ARP spoofing)
sudo python3 main.py --no-spoof

# Save to pcap
sudo python3 main.py --pcap capture.pcap

# All options
sudo python3 main.py -i eth0 -t 192.168.1.10 --pcap out.pcap -v
```

---
