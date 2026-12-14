# 🔍 Python Port Scanner

[![tests](https://github.com/ShoabShakib007/port-scanner/actions/workflows/tests.yml/badge.svg)](https://github.com/ShoabShakib007/port-scanner/actions/workflows/tests.yml) ![Python](https://img.shields.io/badge/python-3.10%2B-blue) ![License: MIT](https://img.shields.io/badge/license-MIT-green)

A fast, multithreaded TCP port scanner written in pure Python (no external libraries). It finds open ports on a host, labels common services, and can grab service banners. It's a simplified version of what tools like Nmap do in the reconnaissance phase of a penetration test.

> ⚠️ **Legal notice:** Only scan systems you own or have explicit written permission to test. Unauthorised scanning may be illegal.

## Features
- TCP connect scanning (full three-way handshake)
- Multithreaded: scans 1,000 ports in seconds
- Flexible port input: `22,80,443`, `1-1024`, or mixed
- Common service identification (SSH, HTTP, RDP, MySQL, ...)
- Optional banner grabbing to identify software versions
- Input validation and clean error handling
- Ctrl+C stops the scan immediately
- Ports that couldn't be checked (e.g. too many open sockets) are reported, never silently counted as closed

## Usage
```bash
# Scan your own machine, ports 1-1024
python port_scanner.py 127.0.0.1

# Scan specific ports on your home router with banner grabbing
python port_scanner.py 192.168.1.1 -p 22,80,443,8080 --banner

# Full options
python port_scanner.py --help
```

### Example output (numbers will vary)
```
[*] Scanning 127.0.0.1 (127.0.0.1) - 1024 ports

PORT    SERVICE       BANNER
22      SSH           SSH-2.0-OpenSSH_9.6
80      HTTP

[*] Done in 1.84s - 2 open port(s)
```

## How it works
1. For each port, the scanner opens a TCP socket and calls `connect_ex()`.
2. If the handshake completes (returns `0`), a service is listening, so the port is **open**.
3. Closed or filtered ports either refuse the connection or time out.
4. A thread pool runs many checks at once, so the scan doesn't wait on each timeout one by one.

> **Note:** Some firewalls, antivirus tools and transparent proxies accept every connection on behalf of the real host, which can make ports look open when they aren't. Banner grabbing (`--banner`) helps confirm what's really there.

## Running the tests
```bash
python -m unittest discover -s tests -v
```
The tests start a real listening socket on your own machine and check that it's detected, including banner grabbing.

## What I learned
- How TCP handshakes reveal open services
- Why exposed ports (e.g. RDP 3389, SMB 445) are a security risk
- Concurrency in Python with `ThreadPoolExecutor`
- Ethical and legal boundaries of security testing

## Future improvements
- UDP scanning
- SYN (half-open) scanning with Scapy
- Export results to JSON/CSV
- Scan a whole subnet (e.g. `192.168.1.0/24`)

## Requirements
Python 3.10+
