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


def main():
    if len(sys.argv) < 2:
        print(f"Usage: {sys.argv[0]} <host> [start_port] [end_port]")
        sys.exit(1)

    host = sys.argv[1]

    try:
        start = int(sys.argv[2]) if len(sys.argv) > 2 else 1
        end = int(sys.argv[3]) if len(sys.argv) > 3 else 65535
    except ValueError:
        print("Bad port range.")
        sys.exit(1)

    if start > end or start < 1 or end > 65535:
        print("Bad port range.")
        sys.exit(1)

    print(f"Scanning {host} ports {start}-{end} ...")
    open_ports = scan_range(host, start, end)

    if open_ports:
        print(f"\nOpen ports: {', '.join(map(str, open_ports))}")
    else:
        print("\nNo open ports found.")


if __name__ == "__main__":
    main()