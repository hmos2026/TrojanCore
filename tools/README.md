# 开发测试工具

本目录是**不依赖真机**的开发/调试工具。业务代码还没写完时，先把协议层和数据通路验证闭环，后续 C++ 内核、ArkTS App 都以这些工具作为验收基准。

## 工具清单

| 文件 | 作用 |
|---|---|
| `mock_trojan_server.py` | 本地 Trojan 仿真服务器：TLS + 认证 + TCP echo/relay + UDP echo/relay + 错误密码拒绝 |
| `trojan_probe.py` | Trojan 协议探针：TCP/UDP/错误密码/证书 pin 检查，对 mock 或真实服务器都能测 |
| `cert_tool.sh` | 生成自签证书、计算/拉取 SHA-256 pin |
| `certs/` | 本地生成的测试证书（已 gitignore 建议） |

## 快速开始

```bash
# 1. 环境检查
scripts/dev.sh doctor

# 2. 一键本地测试（自动启动/停止 mock，跑 TCP + UDP + 错误密码）
scripts/dev.sh test

# 3. 手工调试：先起 mock
scripts/dev.sh mock --port 19443 --password testpass --verbose

# 另开终端：
scripts/dev.sh probe --server 127.0.0.1 --port 19443 --password testpass \
  --insecure --tcp-only --data hello
scripts/dev.sh probe --server 127.0.0.1 --port 19443 --password testpass \
  --insecure --udp-only --udp-echo
```

## 测真实服务器

```bash
# 拉取服务器证书并打印 pin（后续 App 内置固定）
scripts/dev.sh cert fetch YOUR_SERVER_IP 9443

# 真实协议探针
scripts/dev.sh probe --server YOUR_SERVER_IP --port 9443 \
  --password '<你的trojan密码>' --ca tools/certs/remote-YOUR_SERVER_IP-9443.pem \
  --target example.com --target-port 80
```

## mock 的 relay 模式

`echo` 模式只验证协议帧格式；要验证“服务器帮我们出站”的真实链路，用 `relay`：

```bash
# 起一个本地 HTTP 目标
python3 -m http.server 8080

# mock 转发到 127.0.0.1:8080
scripts/dev.sh mock --port 19443 --password testpass --mode relay \
  --target-host 127.0.0.1 --target-port 8080 --verbose

# 探针走 HTTP
scripts/dev.sh probe --server 127.0.0.1 --port 19443 --password testpass \
  --insecure --target 127.0.0.1 --target-port 8080
```

## 协议约定（与 Xray 对齐）

```
TCP:
  client -> server: hex(SHA224(password)) + CRLF + 0x01 + SOCKS5-addr + CRLF + raw bytes

UDP:
  client -> server: hex(SHA224(password)) + CRLF + 0x03 + SOCKS5-addr + CRLF
  each packet:      SOCKS5-addr + uint16_be(payload_len) + CRLF + payload
```

`socks5-addr` = `atyp(0x01=IPv4 / 0x03=域名 / 0x04=IPv6) + addr + uint16_be(port)`。
