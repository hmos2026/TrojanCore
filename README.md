# TrojanCore — 鸿蒙 NEXT Trojan VPN 内核库

独立可复用的 HarmonyOS NEXT VPN C++ 内核：TUN 数据面、Trojan/TLS（证书 pin）、PAC 智能分流、epoll 单线程 reactor。**不含 UI**，通过 NAPI 供任何 ArkTS 应用集成。

> ⚠️ 仅用于连接自己的服务器，请遵守所在地法律法规。

## 结构

```
TrojanCore/
├── core/src/       C++ 内核（引擎/协议/分流/解析，纯 C++17）
├── core/tests/     host 测试（packet/geoip/dns/pac/direct/trojan/engine）
├── core/third_party/  mbedTLS（vendor）
├── napi/           NAPI 桥（napi_init.cpp + CMakeLists + types/libcore）
└── tools/          Python 测试工具（mock server、协议探针、证书生成）
```

## 集成到 HarmonyOS App（git submodule 方式）

```bash
# 1. 在应用仓库添加 submodule
git submodule add <TrojanCore仓库地址> core
# 或直接复制（不使用 submodule）
cp -r TrojanCore/core ./core
cp -r TrojanCore/napi ./entry/src/main/cpp
```

应用侧需要：

1. **VpnExtensionAbility**（创建 tun → protectProcessNet → 调 NAPI start）
2. **证书**：`rawfile/server.crt`（服务器证书，内核做 pin 校验）
3. **配置文件**（Preferences）：服务器地址/密码/分流开关

## NAPI 接口（libcore.so）

```typescript
// 启动内核：tunFd 来自 VpnConnection.create()
core.start(serverAddr: string, password: string, certPem: string,
           mtu: number, split: number, tunFd: number): number;

// 停止 / 状态
core.stop(): number;
core.status(): string;         // JSON: running/err/tcpActive/udpActive/bytesUp/bytesDown/packetsIn/uptimeMs/split/server

// PAC 规则（热更新，无需重连）
core.configurePac(enabled: number, customProxy: string, customDirect: string,
                  downloadedPac: string): number;

// 备用服务器 / kill switch / UDP 快通道
core.configureServers(listJson: string): number;
core.setKillSwitch(enabled: number): number;
core.configureUdpRelay(enabled: number, serverAddr: string, token: string): number;

// 网络变化通知（netLost/netAvailable 时调用）
core.notifyNetworkChanged(): number;

// 查询/失败记录
core.isProxyDomain(domain: string): number;
core.failedList(): string;     // JSON
core.recentDomains(): string;  // JSON
```

## 构建

### macOS 测试（host，无需 HarmonyOS SDK）

```bash
cd core/tests
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j4
# 需先启动 mock 服务器（trojan 认证 testpass）
python3 ../../tools/mock_trojan_server.py --port 19443 --password testpass &
./build/test_engine 127.0.0.1 19443 ../../tools/certs/server.crt
```

### HarmonyOS 交叉编译

```bash
# 用 DevEco 的 clang 交叉编译 libcore.so，链接 mbedTLS：
#   --target=aarch64-linux-ohos --sysroot=<ohos-sdk>/native/sysroot
# 产物放入 entry/libs/arm64-v8a/libcore.so
```

## 内核特性

- **Trojan + TLS**：mbedTLS，服务器证书 SHA-256 pin（防中间人）
- **epoll 单线程 reactor**：所有流 fd 由引擎线程驱动，线程数恒定个位数
- **PAC 智能分流**：内置 gfwlist（4232 条）+ 自定义规则 + 国内 IP 直连（chnroutes2 3908 条）+ **国外 IP 兜底走隧道**
- **DNS 防污染**：PAC 域名 DNS 经隧道出口解析，AAAA 强制 IPv4
- **TCP 栈**：序号映射、窗口缩放、SACK、RTO 重传、乱序缓冲
- **UDP**：trojan UDP 关联帧状态机 + 可选 UDP 快通道
- **稳定性**：流上限、队列背压（暂停读不打断传输）、网络切换清流、自动重连（app 侧）
- **IPv6 双栈**：TUN 支持 v6 流量

## 测试

`core/tests/` 覆盖：IP/TCP/UDP 构造解析、geoip 命中、DNS 报文、PAC 匹配、直连流、Trojan 协议（对 mock）、fake-tun 全链路（握手/12B/4000B/128KB 传输/FIN/乱序+SACK/快重传/UDP echo/分片/ICMP）。

## License

MIT
