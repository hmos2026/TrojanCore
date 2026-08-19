#!/usr/bin/env python3
"""DSH UDP 快通道中继。

协议（每个客户端数据报）:
    token(16 ASCII hex) + atyp(0x01) + IPv4(4B) + port(2B) + payload

服务器校验 token 后，把 payload 转发到目标；目标响应原样回给客户端。
"""
import argparse
import ipaddress
import select
import socket
import struct
import threading
import time

TOKEN_LEN = 16


class Session:
    def __init__(self, client, target, server_sock):
        self.client = client
        self.target = target
        self.server_sock = server_sock
        self.last = time.time()
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.settimeout(0.5)
        self.alive = True
        self.thread = threading.Thread(target=self.reader, daemon=True)
        self.thread.start()

    def reader(self):
        while self.alive:
            try:
                data, _ = self.sock.recvfrom(65535)
                self.server_sock.sendto(data, self.client)
                self.last = time.time()
            except socket.timeout:
                if time.time() - self.last > 300:
                    break
            except OSError:
                break
        self.close()

    def send(self, payload):
        try:
            self.sock.sendto(payload, self.target)
            self.last = time.time()
        except OSError:
            pass

    def close(self):
        self.alive = False
        try:
            self.sock.close()
        except OSError:
            pass


class RelayServer:
    def __init__(self, host, port, token):
        self.host = host
        self.port = port
        self.token = token.encode()
        self.sessions = {}
        self.lock = threading.Lock()
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind((host, port))
        print(f"udp-relay listening {host}:{port} token={token}", flush=True)

    def run(self):
        while True:
            data, client = self.sock.recvfrom(65535)
            self.handle(data, client)

    def handle(self, data, client):
        if len(data) < TOKEN_LEN + 7:
            return
        if data[:TOKEN_LEN] != self.token:
            return
        off = TOKEN_LEN
        atyp = data[off]
        off += 1
        if atyp == 0x01:
            if len(data) < off + 4:
                return
            ip = socket.inet_ntop(socket.AF_INET, data[off:off + 4])
            off += 4
        elif atyp == 0x03:
            if off >= len(data):
                return
            n = data[off]
            off += 1
            if len(data) < off + n:
                return
            ip = data[off:off + n].decode("idna", "replace")
            off += n
        else:
            return
        if len(data) < off + 2:
            return
        port = struct.unpack(">H", data[off:off + 2])[0]
        off += 2
        payload = data[off:]
        target = (ip, port)

        print(f"relay {client} -> {target} {len(payload)}B", flush=True)
        with self.lock:
            s = self.sessions.get(client)
            if s is None or s.target != target:
                if s is not None:
                    s.close()
                try:
                    s = Session(client, target, self.sock)
                except OSError:
                    return
                self.sessions[client] = s
        s.send(payload)


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--host", default="0.0.0.0")
    p.add_argument("--port", type=int, default=8888)
    p.add_argument("--token", required=True, help="客户端配置的相同 token（必须与 App 设置一致）")
    args = p.parse_args()
    RelayServer(args.host, args.port, args.token).run()


if __name__ == "__main__":
    main()
