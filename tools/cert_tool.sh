#!/usr/bin/env bash
# 证书工具：生成自签证书 / 计算 pin / 拉取远端证书并打印 pin。
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
CERT_DIR="${CERT_DIR:-$ROOT/tools/certs}"
mkdir -p "$CERT_DIR"

usage() {
  cat <<'USAGE'
用法:
  tools/cert_tool.sh gen [CN]            生成 tools/certs/server.crt/key 并打印 pin
  tools/cert_tool.sh pin [cert.pem]      打印证书 SHA-256 pin（默认自签证书）
  tools/cert_tool.sh fetch <host> <port> 拉取远端证书并打印 pin

示例:
  tools/cert_tool.sh gen localhost
  tools/cert_tool.sh pin tools/certs/server.crt
  tools/cert_tool.sh fetch YOUR_SERVER_IP 9443
USAGE
  exit 1
}

pin_of() {
  local cert="$1"
  openssl x509 -in "$cert" -outform DER 2>/dev/null | shasum -a 256 | awk '{print toupper($1)}'
}

cmd="${1:-}"; shift || true
case "$cmd" in
  gen)
    cn="${1:-localhost}"
    key="$CERT_DIR/server.key"
    crt="$CERT_DIR/server.crt"
    openssl req -x509 -nodes -newkey rsa:2048 -days 3650 \
      -keyout "$key" -out "$crt" -subj "/CN=${cn}" \
      -addext "subjectAltName=IP:127.0.0.1,DNS:localhost" >/dev/null 2>&1
    echo "已生成: $crt / $key"
    echo "PIN(SHA-256): $(pin_of "$crt")"
    ;;
  pin)
    crt="${1:-$CERT_DIR/server.crt}"
    [ -f "$crt" ] || { echo "证书不存在: $crt"; exit 1; }
    pin_of "$crt"
    ;;
  fetch)
    host="${1:?host}"; port="${2:?port}"
    out="$CERT_DIR/remote-${host}-${port}.pem"
    echo | openssl s_client -connect "$host:$port" -servername "$host" -showcerts 2>/dev/null \
      | awk '/BEGIN CERTIFICATE/{f=1} f{print} /END CERTIFICATE/{f=0}' > "$out"
    [ -s "$out" ] || { echo "拉取证书失败"; exit 1; }
    echo "已保存: $out"
    echo "PIN(SHA-256): $(pin_of "$out")"
    ;;
  *)
    usage
    ;;
esac
