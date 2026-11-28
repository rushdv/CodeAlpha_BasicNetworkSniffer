#!/usr/bin/env python3
"""
Traffic Simulation Suite - CodeAlpha Basic Network Sniffer.

Generates benign local traffic (ICMP, DNS, HTTP, Port Scans, and Credential Payloads)
on the loopback interface (127.0.0.1) for testing, demonstration, and evaluation.
"""

import time
import socket
from scapy.all import IP, TCP, UDP, ICMP, DNS, DNSQR, Raw, send


def print_step(msg: str):
    print(f"\n[*] {msg}...")


def simulate_icmp():
    print_step("1. Sending ICMP Echo Request packets (Ping)")
    pkt = IP(dst="127.0.0.1") / ICMP(type=8, code=0) / Raw(b"ECHO_TEST_PAYLOAD")
    send(pkt, count=2, verbose=False)
    time.sleep(0.5)


def simulate_dns():
    print_step("2. Sending simulated DNS queries (UDP 53)")
    pkt = (
        IP(dst="127.0.0.1")
        / UDP(sport=53000, dport=53)
        / DNS(rd=1, qd=DNSQR(qname="codealpha.cybersecurity.lab"))
    )
    send(pkt, count=2, verbose=False)
    time.sleep(0.5)


def simulate_http_get():
    print_step("3. Sending benign HTTP GET request")
    payload = b"GET /index.html HTTP/1.1\r\nHost: localhost\r\nUser-Agent: SimulatedClient/1.0\r\n\r\n"
    pkt = (
        IP(dst="127.0.0.1")
        / TCP(sport=49152, dport=80, flags="PA", seq=100, ack=200)
        / Raw(payload)
    )
    send(pkt, count=1, verbose=False)
    time.sleep(0.5)


def simulate_credential_leak():
    print_step("4. Sending simulated plaintext credential leak in HTTP POST payload (Triggers Threat Alert)")
    leak_payload = (
        b"POST /api/v1/auth HTTP/1.1\r\n"
        b"Host: auth.internal.lab\r\n"
        b"Content-Type: application/x-www-form-urlencoded\r\n\r\n"
        b"username=admin_user&password=SuperSecretPassword2026!&token=bearer_xyz_sample"
    )
    pkt = (
        IP(dst="127.0.0.1")
        / TCP(sport=49153, dport=8080, flags="PA", seq=300, ack=400)
        / Raw(leak_payload)
    )
    send(pkt, count=1, verbose=False)
    time.sleep(0.5)


def simulate_port_scan():
    print_step("5. Sending rapid TCP SYN probes across multiple ports (Triggers Port Scan Alert)")
    target_ports = [21, 22, 25, 80, 443, 8080]
    for port in target_ports:
        scan_pkt = (
            IP(dst="127.0.0.1")
            / TCP(sport=55555, dport=port, flags="S", seq=1000)
        )
        send(scan_pkt, count=1, verbose=False)
        time.sleep(0.05)


def main():
    print("=" * 60)
    print("   CodeAlpha Basic Network Sniffer - Test Traffic Generator")
    print("=" * 60)
    print("Ensure your sniffer is running in another terminal:")
    print("    sudo ./venv/bin/python3 sniffer.py -i lo -v")
    print("=" * 60)

    try:
        simulate_icmp()
        simulate_dns()
        simulate_http_get()
        simulate_credential_leak()
        simulate_port_scan()

        print("\n[+] All simulation packets transmitted successfully.")
        print("[+] Check your sniffer terminal to observe live dissections and alerts!\n")
    except PermissionError:
        print("\n[!] Error: Sending raw simulation packets requires root privileges.")
        print("Run with: sudo ./venv/bin/python3 scripts/simulate_traffic.py")


if __name__ == "__main__":
    main()
