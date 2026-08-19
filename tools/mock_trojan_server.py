#!/usr/bin/env python3
"""本地 Trojan 协议仿真服务器（开发/测试用）。

支持 TCP echo/relay、UDP echo/relay、错误密码拒绝、自签证书自动生成。
协议格式与 Xray 一致：hex(SHA224(password)) CRLF command SOCKS5-addr CRLF。
"""
import argparse
import hashlib
import ipaddress
import select
import socket
import ssl
import struct
import subprocess
import sys
import threading
import time
from pathlib import Path

CMD_TCP = 0x01
CMD_UDP = 0x03
CMD_MUX = 0x7F
ATYP_IPV4 = 0x01
ATYP_DOMAIN = 0x03
ATYP_IPV6 = 0x04
MAX_AUTH_LINE = 1024
MAX_UDP_PAYLOAD = 65507

# smux v1 帧命令
SMUX_CMD_SYN, SMUX_CMD_FIN, SMUX_CMD_PSH, SMUX_CMD_NOP, SMUX_CMD_UPD = 0, 1, 2, 3, 4


def log(verbose: bool, msg: str) -> None:
    if verbose:
        print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)


def recv_exact(sock, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError(f"eof at {len(buf)}/{n}")
        buf += chunk
    return buf


def recv_line(sock) -> str:
    line = bytearray()
    while True:
        line += recv_exact(sock, 1)
        if line.endswith(b"\r\n"):
            return bytes(line[:-2]).decode("ascii", "replace")
        if len(line) > MAX_AUTH_LINE:
            raise ValueError("auth line too long")


def read_addr(sock):
    head = recv_exact(sock, 1)
    atyp = head[0]
    raw = bytearray(head)
    if atyp == ATYP_IPV4:
        addr = recv_exact(sock, 4)
        host = socket.inet_ntop(socket.AF_INET, addr)
    elif atyp == ATYP_IPV6:
        addr = recv_exact(sock, 16)
        host = socket.inet_ntop(socket.AF_INET6, addr)
    elif atyp == ATYP_DOMAIN:
        length = recv_exact(sock, 1)[0]
        host_bytes = recv_exact(sock, length)
        host = host_bytes.decode("idna")
        raw += bytes([length]) + host_bytes
    else:
        raise ValueError(f"unsupported atyp {atyp:#x}")
    if atyp != ATYP_DOMAIN:
        raw += addr
    port_bytes = recv_exact(sock, 2)
    raw += port_bytes
    port = struct.unpack(">H", port_bytes)[0]
    return atyp, host, port, bytes(raw)


def read_crlf(sock) -> None:
    crlf = recv_exact(sock, 2)
    if crlf != b"\r\n":
        raise ValueError(f"expect CRLF, got {crlf!r}")


def read_udp_frame(sock):
    atyp, host, port, raw_header = read_addr(sock)
    length = struct.unpack(">H", recv_exact(sock, 2))[0]
    read_crlf(sock)
    if length > MAX_UDP_PAYLOAD:
        raise ValueError(f"udp payload too large: {length}")
    return atyp, host, port, raw_header, recv_exact(sock, length)


def write_udp_frame(sock, raw_header: bytes, payload: bytes) -> None:
    sock.sendall(raw_header + struct.pack(">H", len(payload)) + b"\r\n" + payload)


def hex_digest(password: str) -> str:
    return hashlib.sha224(password.encode("utf-8")).hexdigest()


def auto_generate_cert(cert_file: Path, key_file: Path) -> None:
    if cert_file.exists() and key_file.exists():
        return
    cert_file.parent.mkdir(parents=True, exist_ok=True)
    subprocess.run(
        [
            "openssl", "req", "-x509", "-nodes", "-newkey", "rsa:2048",
            "-days", "3650", "-keyout", str(key_file), "-out", str(cert_file),
            "-subj", "/CN=mock-trojan", "-addext",
            "subjectAltName=IP:127.0.0.1,DNS:localhost",
        ],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )


def resolve_host(host: str, port: int):
    try:
        ip = ipaddress.ip_address(host)
        family = socket.AF_INET6 if ip.version == 6 else socket.AF_INET
        return family, (host, port)
    except ValueError:
        for family, _, _, _, sockaddr in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM):
            if family in (socket.AF_INET, socket.AF_INET6):
                return family, sockaddr
        raise RuntimeError(f"cannot resolve {host}")


class Stats:
    def __init__(self) -> None:
        self.conns = 0
        self.tcp = 0
        self.udp = 0
        self.rejected = 0
        self.bytes_up = 0
        self.bytes_down = 0


class MockTrojanServer:
    def __init__(self, args) -> None:
        self.args = args
        self.verbose = args.verbose
        self.stats = Stats()
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.ctx.minimum_version = ssl.TLSVersion.TLSv1_2

    def start(self) -> None:
        auto_generate_cert(Path(self.args.cert), Path(self.args.key))
        self.ctx.load_cert_chain(self.args.cert, self.args.key)
        self.sock.bind((self.args.host, self.args.port))
        self.sock.listen(64)
        print(
            f"mock-trojan listening on {self.args.host}:{self.args.port} "
            f"mode={self.args.mode} password_hash={hex_digest(self.args.password)}",
            flush=True,
        )
        try:
            while True:
                self.sock.settimeout(1.0)
                try:
                    conn, peer = self.sock.accept()
                except socket.timeout:
                    continue
                self.stats.conns += 1
                log(self.verbose, f"accept {peer[0]}:{peer[1]}")
                threading.Thread(target=self.handle_client, args=(conn, peer), daemon=True).start()
        except KeyboardInterrupt:
            pass
        finally:
            self.sock.close()

    def handle_client(self, raw_conn, peer) -> None:
        try:
            tls = self.ctx.wrap_socket(raw_conn, server_side=True)
            auth_hash = recv_line(tls)
            expected = hex_digest(self.args.password)
            if self.args.wrong_password or auth_hash != expected:
                self.stats.rejected += 1
                log(self.verbose, f"reject bad auth from {peer[0]}:{peer[1]} ({auth_hash[:8]}...)")
                return
            cmd = recv_exact(tls, 1)[0]
            if cmd == CMD_TCP:
                self.stats.tcp += 1
                self.handle_tcp(tls, peer)
            elif cmd == CMD_UDP:
                self.stats.udp += 1
                self.handle_udp(tls, peer)
            elif cmd == CMD_MUX:
                self.handle_mux(tls, peer)
            else:
                raise ValueError(f"unsupported command {cmd:#x}")
        except (EOFError, OSError, ValueError, ssl.SSLError) as e:
            log(self.verbose, f"close {peer[0]}:{peer[1]} ({e})")
        finally:
            try:
                raw_conn.close()
            except OSError:
                pass

    def handle_tcp(self, tls, peer) -> None:
        _, host, port, _ = read_addr(tls)
        read_crlf(tls)
        log(self.verbose, f"tcp connect {host}:{port} from {peer[0]}:{peer[1]}")
        if self.args.mode == "relay":
            self.relay_tcp(tls, host, port)
            return
        while True:
            data = tls.recv(16384)
            if not data:
                break
            self.stats.bytes_down += len(data)
            tls.sendall(data)
            self.stats.bytes_up += len(data)
            log(self.verbose, f"tcp echo {len(data)}B to {peer[0]}:{peer[1]}")

    def relay_tcp(self, tls, host: str, port: int) -> None:
        family, sockaddr = resolve_host(host, port)
        upstream = socket.socket(family, socket.SOCK_STREAM)
        upstream.settimeout(10)
        upstream.connect(sockaddr)
        log(self.verbose, f"tcp relay connected {host}:{port}")
        tls.setblocking(False)
        upstream.setblocking(False)
        socks = [tls, upstream]
        try:
            while True:
                readable, _, _ = select.select(socks, [], [], 30)
                if not readable:
                    break
                for sock in readable:
                    try:
                        data = sock.recv(16384)
                    except (ConnectionResetError, ssl.SSLError):
                        data = b""
                    if not data:
                        return
                    if sock is tls:
                        self.stats.bytes_down += len(data)
                        upstream.sendall(data)
                    else:
                        self.stats.bytes_up += len(data)
                        tls.sendall(data)
        finally:
            upstream.close()

    def handle_mux(self, tls, peer) -> None:
        """smux v1 多路复用会话（trojan-go mux 协议）。

        严格模拟 v1 服务器语义（供 MuxClient 端到端测试）：
        - 收 SYN 建流，不回 SYN 确认（smux 服务器 accept 不回复）
        - PSH 数据回显（每条流独立回显，数据原样返回）
        - 收到 FIN 后回 FIN（模拟服务器处理完数据主动关闭）
        - 忽略 UPD / NOP
        """
        _, host, port, _ = read_addr(tls)
        read_crlf(tls)
        log(self.verbose, f"mux session {host}:{port} from {peer[0]}:{peer[1]}")
        if host != "MUX_CONN" or port != 0:
            raise ValueError(f"mux session target must be MUX_CONN:0, got {host}:{port}")

        def send_frame(cmd: int, sid: int, data: bytes = b"") -> None:
            header = bytes([1, cmd]) + struct.pack("<H", len(data)) + struct.pack("<I", sid)
            tls.sendall(header + data)

        def strip_simplesocks(sid: int, data: bytes) -> bytes:
            """剥离每条流首帧的 simplesocks 头，只回显纯数据（同真实服务器）。"""
            if sid in heads_parsed:
                return data
            if len(data) < 4:
                return data
            cmd, atyp = data[0], data[1]
            off = 2
            if atyp == ATYP_IPV4:
                off += 4
            elif atyp == ATYP_IPV6:
                off += 16
            elif atyp == ATYP_DOMAIN:
                if len(data) < 3:
                    return data
                off += 1 + data[2]
            else:
                return data
            off += 2  # port
            if len(data) < off:
                return data
            heads_parsed.add(sid)
            return data[off:]

        heads_parsed = set()
        while True:
            hdr = recv_exact(tls, 8)
            ver, cmd = hdr[0], hdr[1]
            if ver != 1:
                raise ValueError(f"bad smux version {ver}")
            length = struct.unpack("<H", hdr[2:4])[0]
            sid = struct.unpack("<I", hdr[4:8])[0]
            body = recv_exact(tls, length) if length else b""
            if cmd == SMUX_CMD_SYN:
                self.stats.tcp += 1
                log(self.verbose, f"mux stream {sid} opened")
            elif cmd == SMUX_CMD_PSH:
                payload = strip_simplesocks(sid, body)
                self.stats.bytes_down += len(body)
                send_frame(SMUX_CMD_PSH, sid, payload)
                self.stats.bytes_up += len(payload)
            elif cmd == SMUX_CMD_FIN:
                send_frame(SMUX_CMD_FIN, sid)
                log(self.verbose, f"mux stream {sid} closed")
            elif cmd in (SMUX_CMD_UPD, SMUX_CMD_NOP):
                pass  # v1 服务器忽略
            else:
                raise ValueError(f"unknown smux cmd {cmd}")

    def handle_udp(self, tls, peer) -> None:
        _, host, port, _ = read_addr(tls)
        read_crlf(tls)
        log(self.verbose, f"udp associate {host}:{port} from {peer[0]}:{peer[1]}")
        udp = None
        if self.args.mode == "relay":
            family, sockaddr = resolve_host(host, port)
            udp = socket.socket(family, socket.SOCK_DGRAM)
            udp.settimeout(self.args.udp_timeout)
        try:
            while True:
                _, host2, port2, frame_header, payload = read_udp_frame(tls)
                self.stats.bytes_down += len(payload)
                if udp is None:
                    reply_header, reply_payload = frame_header, payload
                else:
                    udp.sendto(payload, sockaddr)
                    try:
                        reply_payload, _ = udp.recvfrom(MAX_UDP_PAYLOAD)
                    except socket.timeout:
                        reply_payload = b""
                    reply_header = frame_header
                write_udp_frame(tls, reply_header, reply_payload)
                self.stats.bytes_up += len(reply_payload)
                log(self.verbose, f"udp frame {host2}:{port2} {len(payload)}B -> {len(reply_payload)}B")
        finally:
            if udp is not None:
                udp.close()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=19443)
    parser.add_argument("--password", default="testpass")
    parser.add_argument("--cert", default="tools/certs/server.crt")
    parser.add_argument("--key", default="tools/certs/server.key")
    parser.add_argument("--mode", choices=["echo", "relay"], default="echo")
    parser.add_argument("--target-host", default="127.0.0.1")
    parser.add_argument("--target-port", type=int, default=8080)
    parser.add_argument("--wrong-password", action="store_true")
    parser.add_argument("--udp-timeout", type=float, default=3.0)
    parser.add_argument("--verbose", action="store_true")
    args = parser.parse_args()
    server = MockTrojanServer(args)
    try:
        server.start()
    finally:
        print(
            f"\nstats: conns={server.stats.conns} tcp={server.stats.tcp} "
            f"udp={server.stats.udp} rejected={server.stats.rejected} "
            f"up={server.stats.bytes_up}B down={server.stats.bytes_down}B",
            flush=True,
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())

