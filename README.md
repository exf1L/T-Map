# T-Map
T-Map is a  simple multithreaded port scanner in Python  give it a host and port range it'll check what's open using a thread pool and show progress as it Still unfinished. Planning to add flags for timeout/threads, UDP support,

How to Use: python3 T-Map.py "Host Ip/Link" [start_port] [end_port]
Example :python3 T-Map.py scanme.nmap.org 100 1024
If no specific port range is provided, it scans all 65k by default.

**Implemented SYN Scans, use with -stealth flag,
** Example: python3 T-Map.py scanme.nmap.org 100 1024 -stealth
