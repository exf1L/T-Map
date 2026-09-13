#!/usr/bin/env python3
 #BY EXF1L, Enjoy

import socket
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed


def scan_port(host, port, timeout=1.0):
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        result = sock.connect_ex((host, port))
        return port, result == 0
    except socket.error:
        return port, False
    finally:
        sock.close()


def scan_range(host, start, end, workers=None):
    open_ports = []
    total = end - start + 1

    if workers is None:
        workers = min(1000, total)

    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = {
            pool.submit(scan_port, host, port): port
            for port in range(start, end + 1)
        }

        done = 0
        for future in as_completed(futures):
            port, is_open = future.result()
            done += 1
            if is_open:
                open_ports.append(port)
                print(f"\r[+] {port}/tcp open".ljust(30))
            # cheap progress every 50 ports
            if done % 50 == 0 or done == total:
                print(f"    scanned {done}/{total}".ljust(30), end="\r")

    print()  # clear the progress line
    return sorted(open_ports)


def scan_range_stealth(host, start, end, batch_size=200, timeout=2):
    # half-open SYN scan, needs root/admin + scapy + npcap
    # batched and sequential on purpose: scapy's sniffer isn't safe to
    # spin up across hundreds of threads at once (races on Windows/Npcap)
    from scapy.all import IP, TCP, sr, send

    open_ports = []
    ports = list(range(start, end + 1))
    total = len(ports)
    done = 0

    for i in range(0, total, batch_size):
        chunk = ports[i:i + batch_size]
        pkts = IP(dst=host) / TCP(dport=chunk, flags="S")
        answered, _ = sr(pkts, timeout=timeout, verbose=0)

        for sent, reply in answered:
            if reply.haslayer(TCP) and reply.getlayer(TCP).flags == 0x12:  # SYN-ACK
                port = sent.dport
                open_ports.append(port)
                print(f"\r[+] {port}/tcp open".ljust(30))
                rst = IP(dst=host) / TCP(dport=port, flags="R", seq=reply.getlayer(TCP).ack)
                send(rst, verbose=0)

        done += len(chunk)
        print(f"    scanned {done}/{total}".ljust(30), end="\r")

    print()  # clear the progress line
    return sorted(open_ports)


def main():
    if len(sys.argv) < 2:
        print(f"Usage: {sys.argv[0]} <host> [start_port] [end_port] [-stealth]")
        sys.exit(1)

    args = sys.argv[1:]
    stealth = "-stealth" in args
    if stealth:
        args.remove("-stealth")

    if not args:
        print(f"Usage: {sys.argv[0]} <host> [start_port] [end_port] [-stealth]")
        sys.exit(1)

    host = args[0]

    try:
        start = int(args[1]) if len(args) > 1 else 1
        end = int(args[2]) if len(args) > 2 else 65535
    except ValueError:
        print("Bad port range.")
        sys.exit(1)

    if start > end or start < 1 or end > 65535:
        print("Bad port range.")
        sys.exit(1)

    if stealth:
        try:
            import scapy  # noqa: F401
        except ImportError:
            print("Stealth mode needs scapy. Install it with: pip install scapy")
            sys.exit(1)
        print(f"Stealth (SYN) scanning {host} ports {start}-{end} ...")
        print("Needs root/admin privileges to send raw packets.")
        open_ports = scan_range_stealth(host, start, end)
    else:
        print(f"Scanning {host} ports {start}-{end} ...")
        open_ports = scan_range(host, start, end)

    if open_ports:
        print(f"\nOpen ports: {', '.join(map(str, open_ports))}")
    else:
        print("\nNo open ports found.")


if __name__ == "__main__":
    main()