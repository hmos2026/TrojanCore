#pragma once

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

#include "common.h"
#include "dns_filter.h"
#include "dns_parse.h"
#include "fragment.h"
#include "geoip.h"
#include "packet.h"
#include "pac.h"
#include "tcp_flow.h"
#include "trojan_client.h"
#include "udp_flow.h"

namespace dc {

class Engine {
 public:
  Engine(Config cfg, int tunFd, LogFn log = nullptr);
  ~Engine();

  bool start(std::string& err);
  void stop();
  Status status();

  // Flow 使用
  TrojanClient* trojanClient() { return &client_; }
  int mtu() const { return mtu_; }
  // kill switch：开启且隧道不健康时，本应走隧道的流量直接丢弃（不放行直连）。
  bool tunnelBlocked() { return cfg_.killSwitch && !client_.tunnelHealthy(); }
  bool useDirect(const Addr& dstIp);
  bool useUdpRelay(const Addr& dstIp);
  void configureUdpRelay(bool enabled, const std::string& addr, const std::string& token);
  // kill switch 运行时开关（启动前调用最稳妥，启动后调用也生效）。
  void setKillSwitch(bool on) { cfg_.killSwitch = on; }
  // 备用服务器列表（host:port，首项为初始服务器）。启动后调用也生效。
  void configureServers(const std::vector<std::string>& addrs) { client_.configureServers(addrs); }
  // 当前服务器地址（host:port），供 UI 状态展示。
  std::string currentServer() { return client_.currentServer(); }
  void copyUdpRelayConfig(std::string& addr, std::string& token);
  // 网络变化通知（netAvailable/netLost/netCapabilitiesChange）：
  // 旧网络上的所有流已随旧路由失效（手机侧连接半死、不再 ACK，待发
  // 队列积压会爆内存/线程）——全部 RST 清理；旧网络的失败计数也已无
  // 意义，重置健康度并立即探测，避免 kill switch 在网络恢复后仍误锁。
  void notifyNetworkChanged();
  // PAC 规则重载后调用：清空 DNS 缓存与强制隧道 IP 标记——旧缓存可能
  // 是规则变更前直连/被污染时期存的（加入代理后仍命中旧结果 = 不生效）。
  void clearDnsCache();
  // DNS 响应观察：命中 PAC 代理域名的 A/AAAA 记录会被强制走隧道。
  void observeDnsResponse(const uint8_t* pkt, size_t len);
  // 记录连接失败的目标（供 UI“连接不上”列表使用）。
  void recordFailed(const Addr& dstIp, uint16_t dstPort);
  // 返回连接失败列表 JSON。
  std::string failedListJson();
  // 返回最近访问域名 JSON。
  std::string recentDomainsJson();
  void sendTcpSegment(const Addr& srcIp, const Addr& dstIp, uint16_t sport, uint16_t dport,
                      uint32_t seq, uint32_t ack, uint8_t flags, uint16_t window,
                      const std::vector<uint8_t>& options,
                      const uint8_t* payload, size_t payloadLen);
  void sendUdpToClient(const Addr& clientIp, uint16_t clientPort,
                       const Addr& remoteIp, uint16_t remotePort,
                       const uint8_t* payload, size_t payloadLen);
  void addBytesUp(uint64_t n) { bytesUp_ += n; }
  void addBytesDown(uint64_t n) { bytesDown_ += n; }
  void log(const std::string& line);
  bool hasLog() const { return static_cast<bool>(logFn_); }

  void removeTcpFlow(const std::string& key);
  void removeUdpFlow(const std::string& key);
  // 流连接完成后注册远端 fd 到引擎 epoll（数据面由引擎单线程驱动）。
  // 可从 worker 线程调用（epoll_ctl 线程安全）；fd 映射持有 shared_ptr
  // 保活流对象，防止 epoll 事件分发时 use-after-free。
  void registerTcpFd(int fd, std::shared_ptr<TcpFlow> flow);
  void registerUdpFd(int fd, std::shared_ptr<UdpFlow> flow);
  // 修改流的 epoll 事件：wantWrite=true 时监听 EPOLLOUT（写背压）。
  void wantWriteFd(int fd, bool wantWrite);
  // 背压暂停/恢复读：手机侧 ACK 慢导致队列积压时暂停从远端读取
  // （TCP 背压自然传导到对端），队列消化后恢复 —— 不打断正常传输。
  void pauseReadFd(int fd);
  void resumeReadFd(int fd);

 private:
  void runLoop();
  // epoll 循环内：tun fd 可读 → 读包分发（原 runLoop 主体）。
  void handleTunReadable();
  // epoll 循环内：每 250ms tick —— 所有 TCP 流的 RTO 检查（原每流
  // 一个定时器线程）+ 周期清理。
  void rtoTickAll();
  // 网络变化清流（引擎线程执行，见 notifyNetworkChanged 注释）。
  void handleNetworkChanged();
  // 隧道保活探测线程：周期性主动连接服务器（目标为服务器自身），
  // 隧道静默死亡（隔夜 WiFi 断开、服务器断连）时无需等用户流量
  // 触发即可发现；成功清零失败计数，失败计入 kill switch/failover。
  void probeLoop();
  static int64_t steadyNowMs();
  bool handlePacket(const uint8_t* pkt, size_t len);
  void handleTcpPacket(const ParsedIp& ip, const uint8_t* data, size_t len);
  void handleUdpPacket(const ParsedIp& ip, const uint8_t* data, size_t len);
  void handleIcmpPacket(const ParsedIp& ip, const uint8_t* data, size_t len);
  void reapIdleUdpFlows();
  void sendL4Packet(const Addr& srcIp, const Addr& dstIp, uint8_t proto,
                    const uint8_t* payload, size_t payloadLen);

  Config cfg_;
  int tunFd_;
  int mtu_;
  TrojanClient client_;
  LogFn logFn_;

  std::atomic<bool> running_{false};
  std::thread thread_;
  std::chrono::steady_clock::time_point started_;

  // 探测线程（probeMu_ 保护 wait 状态；探测进行中不接受新探测）。
  static constexpr int64_t kProbeIntervalMs = 30000;  // 隧道保活探测间隔
  static constexpr int kProbeTimeoutMs = 8000;        // 探测连接/握手预算
  std::thread probeThread_;
  std::mutex probeMu_;
  std::condition_variable probeCv_;
  bool probeWake_ = false;        // 网络变化唤醒标志（probeMu_ 保护）
  bool probeInFlight_ = false;    // 探测进行中（probeMu_ 保护）

  DnsCache dnsCache_;
  FragmentReassembler fragReasm_;
  std::mutex dnsMu_;
  // 键为 addrToString 结果（IPv4/IPv6 统一）。
  std::unordered_map<std::string, bool> forceTunnelIps_;
  std::unordered_map<std::string, std::string> ipDomains_;

  struct FailedEntry {
    Addr ip;
    uint16_t port;
    std::string domain;
    int64_t at;
  };
  std::mutex failedMu_;
  std::vector<FailedEntry> failed_;

  struct RecentDomain {
    std::string domain;
    int64_t at;
  };
  std::mutex recentMu_;
  std::vector<RecentDomain> recentDomains_;

  std::mutex flowsMu_;
  std::unordered_map<std::string, std::shared_ptr<TcpFlow>> tcpFlows_;
  std::unordered_map<std::string, std::shared_ptr<UdpFlow>> udpFlows_;
  // 远端 fd → 流（weak：流析构后分发时 lock 失败即清理残留条目，
  // 防 fd 复用后命中过期条目）。epoll 事件分发用，flowsMu_ 保护。
  std::unordered_map<int, std::weak_ptr<TcpFlow>> tcpByFd_;
  std::unordered_map<int, std::weak_ptr<UdpFlow>> udpByFd_;
  int epfd_ = -1;
  // 网络变化待处理标志：notifyNetworkChanged（NAPI 线程）只置位，
  // 引擎线程 tick 里实际清流 —— NAPI 线程 join worker 会阻塞 JS 主
  // 线程（高负载 + 网络切换时最长 15s），被系统冻结检测杀进程。
  std::atomic<bool> networkChanged_{false};
  // tun 停滞检测（路由失效）：最近一次 tun 收包时刻 / 引擎启动时刻。
  int64_t startedMs_ = 0;
  int64_t lastTunPacketMs_ = 0;
  std::atomic<uint64_t> tunWriteDrops_{0};  // tun 写 EAGAIN 丢弃计数
  uint64_t lastTunDrops_ = 0;               // 上次 tick 的丢弃数
  int stallTicks_ = 0;                      // 连续停滞 tick 数
  // tun 读残留缓冲：流式 fake-tun（macOS socketpair）read 可能截断
  // 在包中间，尾部字节必须保留到下次 read 拼接（真机包设备恒为空）。
  std::vector<uint8_t> tunPending_;
  // 并发流上限：每流 1-2 个线程 + 独立 TLS 连接 + 待发队列，
  // 重流量 App（X/抖音等）瞬时建几十上百流会让进程线程/内存爆炸，
  // 手机内存到达临界后被系统 LMK 杀掉 → 整个 VPN 消失。超限拒绝新流
  // （TCP 回 RST，客户端会自动重试，老流退场后自然恢复）。
  // 数值权衡：半死流 RST 快速终结 + 网络切换清流 + 队列 256KB 封顶后，
  // 流表里基本都是活流，内存可控（最坏 128×256KB≈32MB），上限可以
  // 放宽到正常使用永不触发；真机实测普通负载 50+ UDP 流（系统组件
  // 预连接），48 会误伤，故取 96。彻底消除上限依赖需 epoll 线程池化
  // （v2）：线程数降到个位数后上限可大幅提高甚至移除。
  static constexpr size_t kMaxTcpFlows = 128;
  static constexpr size_t kMaxUdpFlows = 96;

  std::mutex writeMu_;
  std::atomic<uint64_t> bytesUp_{0};
  std::atomic<uint64_t> bytesDown_{0};
  std::atomic<uint64_t> packetsIn_{0};
  std::atomic<uint64_t> packetsDropped_{0};
  std::atomic<bool> udpRelayEnabled_{false};
  std::string udpRelayAddr_;
  std::string udpRelayToken_;
  std::mutex udpRelayMu_;

  std::atomic<int64_t> tcpActive_{0};
  std::atomic<int64_t> udpActive_{0};
  std::string lastError_;
  std::mutex errMu_;
};

}  // namespace dc
