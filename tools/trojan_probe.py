#!/usr/bin/env python3
"""Trojan 协议探针：对本地 mock 或远程服务器做端到端验证。

不依赖任何客户端，直接构造 TLS + Trojan 握手，适合：
  - 验证服务器是否真正理解 Trojan 协议
  - 验证 TCP CONNECT 数据通路
  - 验证 UDP ASSOCIATE 数据通路
  - 验证错误密码会被拒绝
  - 验证证书 pin 是否与内置证书一致

示例：
  # 测本地 mock（echo 模式）
  tools/trojan_probe.py --server 127.0.0.1 --port 19443 --password testpass \
      --insecure --tcp-only --data hello
  tools/trojan_probe.py --server 127.0.0.1 --port 19443 --password testpass \
      --insecure --udp-only --udp-echo

  # 测真实服务器
  tools/trojan_probe.py --server YOUR_SERVER_IP --port 9443 \
      --password '<你的密码>' --ca tools/certs/server.crt \
      --target example.com --target-port 80
"""
import argparse
import hashlib
import ipaddress
import socket
import ssl
import struct
import sys
import time

CMD_TCP = 0x01
CMD_UDP = 0x03
ATYP_IPV4 = 0x01
ATYP_DOMAIN = 0x03
ATYP_IPV6 = 0x04


def recv_exact(sock, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError(f"eof at {len(buf)}/{n}")
        buf += chunk
    return buf


def encode_addr(host: str, port: int) -> bytes:
    try:
        ip = ipaddress.ip_address(host)
        if ip.version == 6:
            return bytes([ATYP_IPV6]) + ip.packed + struct.pack(">H", port)
        return bytes([ATYP_IPV4]) + ip.packed + struct.pack(">H", port)
    except ValueError:
        raw = host.encode("idna")
        if len(raw) > 255:
            raise ValueError(f"domain too long: {host}")
        return bytes([ATYP_DOMAIN, len(raw)]) + raw + struct.pack(">H", port)


def decode_addr(data: bytes, offset: int = 0):
    atyp = data[offset]
    offset += 1
    if atyp == ATYP_IPV4:
        host = socket.inet_ntop(socket.AF_INET, data[offset:offset + 4])
        offset += 4
    elif atyp == ATYP_IPV6:
        host = socket.inet_ntop(socket.AF_INET6, data[offset:offset + 16])
        offset += 16
    elif atyp == ATYP_DOMAIN:
        length = data[offset]
        offset += 1
        host = data[offset:offset + length].decode("idna", "replace")
        offset += length
    else:
        raise ValueError(f"bad atyp {atyp:#x}")
    port = struct.unpack(">H", data[offset:offset + 2])[0]
    offset += 2
    return atyp, host, port, offset


def sha224_hex(password: str) -> str:
    return hashlib.sha224(password.encode("utf-8")).hexdigest()


def make_tls_context(args) -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    if args.ca:
        ctx.load_verify_locations(args.ca)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_REQUIRED
    elif args.insecure:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    else:
        ctx.check_hostname = False
    return ctx


def connect_tls(args):
    raw = socket.create_connection((args.server, args.port), timeout=args.timeout)
    raw.settimeout(args.timeout)
    tls = make_tls_context(args).wrap_socket(raw, server_hostname=args.sni or args.server)
    pin = hashlib.sha256(tls.getpeercert(binary_form=True)).hexdigest().upper()
    print(f"TLS ok: version={tls.version()} cipher={tls.cipher()[0]} pin={pin}")
    if args.pin:
        want = args.pin.upper().replace(":", "")
        if pin != want:
            raise RuntimeError(f"pin mismatch: got {pin}, want {want}")
        print("PIN check: PASS")
    return tls


def trojan_handshake(tls, password: str, cmd: int, host: str, port: int) -> None:
    header = sha224_hex(password).encode() + b"\r\n" + bytes([cmd]) + encode_addr(host, port) + b"\r\n"
    tls.sendall(header)


def build_dns_query(domain: str, qid: int = 0x7B7B) -> bytes:
    q = struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0)
    for label in domain.split("."):
        raw = label.encode("idna")
        q += bytes([len(raw)]) + raw
    q += b"\x00" + struct.pack(">HH", 1, 1)
    return q


def test_tcp(args, tls) -> bool:
    trojan_handshake(tls, args.password, CMD_TCP, args.target, args.target_port)
    if args.http:
        req = (
            f"GET / HTTP/1.1\r\nHost: {args.http_host or args.target}\r\n"
            "User-Agent: trojan-probe/1.0\r\nConnection: close\r\n\r\n"
        ).encode()
        tls.sendall(req)
        data = b""
        deadline = time.time() + args.timeout
        while time.time() < deadline:
            try:
                chunk = tls.recv(65536)
            except socket.timeout:
                break
            if not chunk:
                break
            data += chunk
        first_line = data.split(b"\r\n", 1)[0].decode("latin1", "replace")
        print(f"TCP HTTP: {len(data)}B, first line: {first_line}")
        return first_line.startswith("HTTP/")
    payload = args.data.encode() if args.data else b"ping-trojan-probe"
    tls.sendall(payload)
    reply = recv_exact(tls, len(payload))
    print(f"TCP echo: {len(reply)}B {reply[:32]!r}")
    return reply == payload


def read_udp_frame(tls):
    head = recv_exact(tls, 1)
    atyp = head[0]
    if atyp == ATYP_IPV4:
        addr = recv_exact(tls, 4)
    elif atyp == ATYP_IPV6:
        addr = recv_exact(tls, 16)
    elif atyp == ATYP_DOMAIN:
        length = recv_exact(tls, 1)[0]
        addr = recv_exact(tls, length)
    else:
        raise ValueError(f"bad udp atyp {atyp:#x}")
    port = struct.unpack(">H", recv_exact(tls, 2))[0]
    length = struct.unpack(">H", recv_exact(tls, 2))[0]
    crlf = recv_exact(tls, 2)
    if crlf != b"\r\n":
        raise ValueError(f"bad udp crlf {crlf!r}")
    payload = recv_exact(tls, length)
    return atyp, addr, port, payload


def test_udp(args, tls) -> bool:
    trojan_handshake(tls, args.password, CMD_UDP, args.udp_target, args.udp_port)
    if args.udp_payload_hex:
        payload = bytes.fromhex(args.udp_payload_hex)
        is_dns = False
    else:
        payload = build_dns_query("example.com")
        is_dns = True
    frame = encode_addr(args.udp_target, args.udp_port) + struct.pack(">H", len(payload)) + b"\r\n" + payload
    tls.sendall(frame)
    _, _, _, reply = read_udp_frame(tls)
    print(f"UDP reply: {len(reply)}B hex={reply[:24].hex()}")
    if args.udp_echo:
        ok = reply == payload
        print(f"UDP echo: {'PASS' if ok else 'FAIL'}")
        return ok
    if is_dns:
        if len(reply) < 4:
            print("UDP DNS: FAIL (reply too short)")
            return False
        qid = struct.unpack(">H", reply[0:2])[0]
        qr = (reply[2] & 0x80) != 0
        ok = qid == 0x7B7B and qr
        print(f"UDP DNS: {'PASS' if ok else 'FAIL'} (qid={qid:#x}, qr={qr})")
        return ok
    return len(reply) > 0


def test_wrong_password(args) -> bool:
    tls = connect_tls(args)
    trojan_handshake(tls, "this-is-wrong-password", CMD_TCP, args.target, args.target_port)
    tls.sendall(b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
    try:
        data = tls.recv(4096)
    except (socket.timeout, ssl.SSLError, ConnectionResetError, OSError):
        data = b""
    print(f"Wrong password: received {len(data)}B before close (expect 0)")
    return len(data) == 0


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--server", default="127.0.0.1")
    p.add_argument("--port", type=int, default=19443)
    p.add_argument("--password", default="testpass")
    p.add_argument("--ca", help="PEM CA/自签证书，用于校验证书")
    p.add_argument("--pin", help="期望的证书 SHA-256 pin（可选）")
    p.add_argument("--insecure", action="store_true", help="跳过证书校验（仅测试用）")
    p.add_argument("--sni", help="TLS SNI，默认取 --server")
    p.add_argument("--timeout", type=float, default=10.0)

    p.add_argument("--target", default="example.com", help="TCP 目标地址")
    p.add_argument("--target-port", type=int, default=80)
    p.add_argument("--http", action="store_true", default=True, help="TCP 测试发 HTTP GET（默认开）")
    p.add_argument("--http-host", help="HTTP Host 头，默认取 target")
    p.add_argument("--data", help="TCP echo 测试要发送的数据；指定后 --http 自动关闭")
    p.add_argument("--tcp-only", action="store_true")
    p.add_argument("--udp-target", default="1.1.1.1")
    p.add_argument("--udp-port", type=int, default=53)
    p.add_argument("--udp-payload-hex", help="自定义 UDP payload；默认构造 example.com 的 DNS 查询")
    p.add_argument("--udp-echo", action="store_true", help="UDP 测试期望回显（配合 mock echo 模式）")
    p.add_argument("--udp-only", action="store_true")
    p.add_argument("--wrong-password-test", action="store_true")
    args = p.parse_args()

    if args.data:
        args.http = False

    results = []
    try:
        if args.wrong_password_test:
            results.append(("wrong-password", test_wrong_password(args)))
            return 0 if all(v for _, v in results) else 1

        tls = connect_tls(args)
        try:
            if not args.udp_only:
                ok = test_tcp(args, tls)
                print(f"TCP test: {'PASS' if ok else 'FAIL'}")
                results.append(("tcp", ok))
            if not args.tcp_only:
                ok = test_udp(args, tls)
                print(f"UDP test: {'PASS' if ok else 'FAIL'}")
                results.append(("udp", ok))
        finally:
            tls.close()
    except Exception as e:
        print(f"FAIL: {type(e).__name__}: {e}")
        return 1

    if not results:
        print("no test selected")
        return 1
    return 0 if all(v for _, v in results) else 1


if __name__ == "__main__":
    sys.exit(main())
