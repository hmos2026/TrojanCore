#!/usr/bin/env python3
"""IPv6 直连 echo server（测试用）：在 ::1 上同时监听 TCP 与 UDP，原样回显。

用法：python3 echo_server.py [port]（默认 55555）
测试方通过 V6_ECHO_PORT 环境变量把端口传给 test_engine。
"""
import socket
import sys
import threading

PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 55555


def tcp_echo():
    s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("::1", PORT))
    s.listen(16)
    while True:
        conn, _ = s.accept()
        def handle(c):
            with c:
                while True:
                    data = c.recv(65536)
                    if not data:
                        break
                    c.sendall(data)
        threading.Thread(target=handle, args=(conn,), daemon=True).start()


def udp_echo():
    s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    s.bind(("::1", PORT))
    while True:
        data, addr = s.recvfrom(65536)
        s.sendto(data, addr)


threading.Thread(target=tcp_echo, daemon=True).start()
threading.Thread(target=udp_echo, daemon=True).start()
print(f"echo-server listening on [::1]:{PORT} (tcp+udp)", flush=True)
while True:
    import time
    time.sleep(3600)
