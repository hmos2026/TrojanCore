#include "engine.h"

#include <arpa/inet.h>
#include <csignal>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <string.h>
#include <unistd.h>

#if defined(__APPLE__)
// macOS 无 epoll（仅测试主机使用）：用 poll 模拟水平触发语义。
// 引擎只用 EPOLLIN/EPOLLOUT/ERR/HUP + ADD/MOD/DEL，可完全模拟；
// 真机（OHOS/Linux）走系统 epoll。epoll_ctl 可从 worker 线程调用
// （shim 内加锁），epoll_wait 快照后释放锁。
#include <mutex>
#include <vector>

struct epoll_event {
  uint32_t events;
  union {
    void* ptr;
    int fd;
  } data;
};
#define EPOLLIN 0x1
#define EPOLLOUT 0x2
#define EPOLLERR 0x4
#define EPOLLHUP 0x8
#define EPOLL_CTL_ADD 1
#define EPOLL_CTL_MOD 2
#define EPOLL_CTL_DEL 3

struct ShimPollEntry {
  int fd;
  uint32_t events;
};
static std::mutex g_shimMu;
static std::vector<ShimPollEntry> g_shim;
static int g_shimEpfd = 0;

static int shimEpollCreate1(int) {
  std::lock_guard<std::mutex> lock(g_shimMu);
  return ++g_shimEpfd;
}
static int shimEpollCtl(int, int op, int fd, struct epoll_event* ev) {
  std::lock_guard<std::mutex> lock(g_shimMu);
  auto it = std::find_if(g_shim.begin(), g_shim.end(),
                         [fd](const ShimPollEntry& e) { return e.fd == fd; });
  if (op == EPOLL_CTL_ADD) {
    if (it != g_shim.end()) return -1;
    g_shim.push_back({fd, ev != nullptr ? ev->events : 0});
  } else if (op == EPOLL_CTL_MOD) {
    if (it == g_shim.end()) return -1;
    it->events = ev != nullptr ? ev->events : 0;
  } else if (op == EPOLL_CTL_DEL) {
    if (it != g_shim.end()) g_shim.erase(it);
  }
  return 0;
}
static int shimEpollWait(int, struct epoll_event* events, int maxevents, int timeoutMs) {
  std::vector<ShimPollEntry> snapshot;
  {
    std::lock_guard<std::mutex> lock(g_shimMu);
    snapshot = g_shim;
  }
  if (snapshot.empty()) {
    if (timeoutMs > 0) usleep((useconds_t)(timeoutMs * 1000));
    return 0;
  }
  std::vector<struct pollfd> pfds(snapshot.size());
  for (size_t i = 0; i < snapshot.size(); i++) {
    pfds[i].fd = snapshot[i].fd;
    pfds[i].events = 0;
    if ((snapshot[i].events & EPOLLIN) != 0) pfds[i].events |= POLLIN;
    if ((snapshot[i].events & EPOLLOUT) != 0) pfds[i].events |= POLLOUT;
    pfds[i].revents = 0;
  }
  // 短超时循环：macOS poll 长超时对部分 fd 组合会异常阻塞（实测
  // 250ms 超时在 SOCK_DGRAM socketpair + 对端关闭组合下卡 20 秒）。
  int n = 0;
  int waited = 0;
  while (waited < timeoutMs) {
    n = ::poll(pfds.data(), (nfds_t)pfds.size(), 10);
    if (n != 0) break;
    waited += 10;
  }
  if (n <= 0) return n;
  int out = 0;
  for (size_t i = 0; i < pfds.size() && out < maxevents; i++) {
    short rev = pfds[i].revents;
    if (rev == 0) continue;
    events[out].events = 0;
    if ((rev & (POLLIN | POLLHUP | POLLERR)) != 0) events[out].events |= EPOLLIN;
    if ((rev & (POLLOUT | POLLERR)) != 0) events[out].events |= EPOLLOUT;
    if ((rev & POLLHUP) != 0) events[out].events |= EPOLLHUP;
    events[out].data.fd = pfds[i].fd;
    out++;
  }
  return out;
}
#define epoll_create1 shimEpollCreate1
#define epoll_ctl shimEpollCtl
#define epoll_wait shimEpollWait
#else
#include <sys/epoll.h>
#endif

#include <algorithm>
#include <ctime>

#include "dns_filter.h"
#include "dns_parse.h"
#include "geoip.h"
#ifdef DSH_OHOS
#define LOG_DOMAIN 0x0000
#define LOG_TAG "DshCore"
#include "hilog/log.h"
#endif
#include "net_util.h"

namespace dc {

Engine::Engine(Config cfg, int tunFd, LogFn log)
    : cfg_(std::move(cfg)),
      tunFd_(tunFd),
      mtu_(cfg_.mtu > 576 ? cfg_.mtu : 1400),
      client_(cfg_.serverAddr, cfg_.password, cfg_.certPem),
      logFn_(std::move(log)) {}

Engine::~Engine() {
  stop();
}

bool Engine::start(std::string& err) {
  if (running_) return true;
  if (tunFd_ < 0) {
    err = "invalid tun fd";
    return false;
  }
  if (!client_.init(err)) {
    return false;
  }
  // 忽略 SIGPIPE：服务器关闭空闲连接（隔夜场景）后，向已关闭的 socket
  // 写数据会触发 SIGPIPE，默认行为直接杀死整个 VpnExt 进程 —— 表现为
  // "VPN 程序挂了"。write 失败改由错误码处理（writeAll 返回 false）。
  signal(SIGPIPE, SIG_IGN);
  startedMs_ = steadyNowMs();
  lastTunPacketMs_ = startedMs_;
  // tun 设非阻塞：epoll 循环必须在无数据时立即返回（阻塞 fd 的二次
  // read 会卡死引擎线程，导致所有流事件断流）。
  int flags = fcntl(tunFd_, F_GETFL, 0);
  if (flags >= 0) fcntl(tunFd_, F_SETFL, flags | O_NONBLOCK);
  running_ = true;
  started_ = std::chrono::steady_clock::now();
  thread_ = std::thread([this] { runLoop(); });
  probeThread_ = std::thread([this] { probeLoop(); });
  return true;
}

int64_t Engine::steadyNowMs() {
  return std::chrono::duration_cast<std::chrono::milliseconds>(
             std::chrono::steady_clock::now().time_since_epoch())
      .count();
}

void Engine::stop() {
  if (!running_.exchange(false)) {
    return;
  }
  int fd = tunFd_;
  if (fd >= 0) {
    ::shutdown(fd, SHUT_RDWR);  // 唤醒 poll
  }
  // 唤醒探测线程（探测最长 kProbeTimeoutMs + 握手超时，join 有界等待）。
  {
    std::lock_guard<std::mutex> lock(probeMu_);
    probeWake_ = true;
  }
  probeCv_.notify_all();
  if (probeThread_.joinable()) {
    probeThread_.join();
  }
  if (thread_.joinable()) {
    thread_.join();
  }

  std::vector<std::shared_ptr<TcpFlow>> tcps;
  std::vector<std::shared_ptr<UdpFlow>> udps;
  {
    std::lock_guard<std::mutex> lock(flowsMu_);
    for (auto& kv : tcpFlows_) tcps.push_back(kv.second);
    for (auto& kv : udpFlows_) udps.push_back(kv.second);
    tcpFlows_.clear();
    udpFlows_.clear();
  }
  for (auto& f : tcps) f->close();
  for (auto& f : udps) f->close();
}

Status Engine::status() {
  Status st;
  st.running = running_;
  st.tcpActive = tcpActive_.load();
  st.udpActive = udpActive_.load();
  st.bytesUp = bytesUp_.load();
  st.bytesDown = bytesDown_.load();
  st.packetsIn = packetsIn_.load();
  st.packetsDropped = packetsDropped_.load();
  st.split = cfg_.split;
  if (running_) {
    st.uptimeMs = std::chrono::duration_cast<std::chrono::milliseconds>(
                      std::chrono::steady_clock::now() - started_)
                      .count();
  }
  {
    std::lock_guard<std::mutex> lock(errMu_);
    st.err = lastError_;
  }
  return st;
}

void Engine::runLoop() {
  // v2 单线程 reactor：epoll 统一驱动 tun 与所有流 fd（读/写背压），
  // 线程数从"每流 1-2 个"降到引擎 + 探测 + 瞬时连接线程。
  epfd_ = epoll_create1(0);
  if (epfd_ < 0) {
    std::lock_guard<std::mutex> lock(errMu_);
    lastError_ = "epoll_create failed";
    running_ = false;
    return;
  }
  {
    struct epoll_event ev;
    memset(&ev, 0, sizeof(ev));
    ev.events = EPOLLIN;
    ev.data.fd = tunFd_;
    epoll_ctl(epfd_, EPOLL_CTL_ADD, tunFd_, &ev);
  }
  uint8_t buf[65536];
  struct epoll_event events[64];
  while (running_) {
    int n = epoll_wait(epfd_, events, 64, 250);
    if (n < 0) {
      if (errno == EINTR) continue;
      {
        std::lock_guard<std::mutex> lock(errMu_);
        lastError_ = "epoll wait failed: " + std::string(strerror(errno));
      }
      running_ = false;
      break;
    }
    for (int i = 0; i < n; i++) {
      int fd = events[i].data.fd;
      uint32_t evs = events[i].events;
      if (fd == tunFd_) {
        if ((evs & (EPOLLERR | EPOLLHUP)) != 0) {
          std::lock_guard<std::mutex> lock(errMu_);
          lastError_ = "tun fd closed";
          running_ = false;
          break;
        }
        handleTunReadable();
        continue;
      }
      // 流 fd：weak 过期条目（流已析构）直接清理，防 fd 复用误分发。
      std::shared_ptr<TcpFlow> tflow;
      std::shared_ptr<UdpFlow> uflow;
      {
        std::lock_guard<std::mutex> lock(flowsMu_);
        auto it = tcpByFd_.find(fd);
        if (it != tcpByFd_.end()) {
          tflow = it->second.lock();
          if (!tflow) tcpByFd_.erase(it);
        } else {
          auto iu = udpByFd_.find(fd);
          if (iu != udpByFd_.end()) {
            uflow = iu->second.lock();
            if (!uflow) udpByFd_.erase(iu);
          }
        }
      }
      if (!tflow && !uflow) continue;
      if ((evs & (EPOLLERR | EPOLLHUP)) != 0) {
        if (tflow) {
          if ((evs & EPOLLIN) != 0) tflow->onRemoteReadable();  // 错误前先取数据
          else tflow->close();
        } else {
          uflow->onRemoteReadable();
        }
        continue;
      }
      if ((evs & EPOLLOUT) != 0) {
        if (tflow) tflow->onRemoteWritable();
        else uflow->onRemoteWritable();
      }
      if ((evs & EPOLLIN) != 0) {
        if (tflow) tflow->onRemoteReadable();
        else uflow->onRemoteReadable();
      }
    }
    // 250ms tick：网络变化清流 / RTO / UDP 空闲回收 / DNS / 分片 / failover。
    if (networkChanged_.exchange(false)) {
      handleNetworkChanged();
    }
    rtoTickAll();
    reapIdleUdpFlows();
    dnsCache_.reap((int64_t)time(nullptr));
    fragReasm_.reap(steadyNowMs());
    if (client_.maybeFailover()) {
      log("server failover -> " + client_.currentServer());
    }
    // 路由失效检测：系统可能撤销 VPN 默认路由（实测连接 2-3 分钟后
    // 手机流量不再进 tun，引擎写 tun 持续被内核丢弃——TX dropped 暴涨，
    // 而旧连接残留重传会干扰"tun 无包"判定，故以写丢弃为信号）。
    // 连续 3 个 tick（≈750ms）内有新增丢弃且已运行 2 分钟 → 标记 err，
    // UI 检测到后自动重建连接（引擎保持运行，UI 重连时 stop 会清理）。
    int64_t nowMs = steadyNowMs();
    uint64_t drops = tunWriteDrops_.load();
    if (nowMs - startedMs_ > 120000 && drops > lastTunDrops_ && nowMs - lastTunPacketMs_ > 30000) {
      stallTicks_++;
      if (stallTicks_ >= 3) {
        std::lock_guard<std::mutex> lock(errMu_);
        if (lastError_.empty()) {
          lastError_ = "tun route lost, auto restart needed";
          log("tun route lost (write drops " + std::to_string(drops) + "), waiting for UI restart");
        }
      }
    } else {
      stallTicks_ = 0;
    }
    lastTunDrops_ = drops;
  }
  running_ = false;
  ::close(epfd_);
  epfd_ = -1;
}

void Engine::handleTunReadable() {
  lastTunPacketMs_ = steadyNowMs();
  // tun fd 在 start() 已设 O_NONBLOCK：读到 EAGAIN 返回（水平触发 epoll
  // 保证剩余数据会再次触发）。旧实现 while 循环在阻塞 fd 上二次 read 会
  // 永久卡死引擎线程 —— 所有流 fd 事件无人处理 → 隧道断流 → 系统探测
  // 失败撤销 VPN（实测真机扩展被系统回收）。
  uint8_t buf[65536];
  while (true) {
    ssize_t n = read(tunFd_, buf, sizeof(buf));
    if (n <= 0) {
      if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) return;
      break;  // tun 已关闭
    }
    tunPending_.insert(tunPending_.end(), buf, buf + n);
    // 按 IP 包长度逐包消费：真机 tun 是包设备（每次 read 一个完整包），
    // macOS fake-tun 是流式 socketpair —— 一次 read 可能粘多个包，且
    // read 可能截断在包中间；截断尾部必须保留到下次 read 拼接，否则
    // 流错位 → 后续包全乱（实测 128KB 传输大批 gap）。
    size_t off = 0;
    while (off + 20 <= tunPending_.size()) {
      size_t pktLen = 0;
      uint8_t ver = (uint8_t)(tunPending_[off] >> 4);
      if (ver == 4) {
        pktLen = ((size_t)tunPending_[off + 2] << 8) | tunPending_[off + 3];
      } else if (ver == 6) {
        pktLen = 40 + (((size_t)tunPending_[off + 4] << 8) | tunPending_[off + 5]);
      } else {
        break;  // 无法解析：放弃剩余（防死循环）
      }
      if (pktLen < 20 || off + pktLen > tunPending_.size()) {
        break;  // 包不完整：保留到下次 read 拼接
      }
      packetsIn_++;
      if (!handlePacket(tunPending_.data() + off, pktLen)) {
        packetsDropped_++;
      }
      off += pktLen;
    }
    if (off > 0) {
      tunPending_.erase(tunPending_.begin(), tunPending_.begin() + (std::ptrdiff_t)off);
    }
    // 残留异常累积（无法解析的垃圾流）：防内存无限增长。
    if (tunPending_.size() > 256 * 1024) {
      tunPending_.clear();
      packetsDropped_++;
    }
  }
}

void Engine::rtoTickAll() {
  std::vector<std::shared_ptr<TcpFlow>> flows;
  {
    std::lock_guard<std::mutex> lock(flowsMu_);
    for (auto& kv : tcpFlows_) flows.push_back(kv.second);
  }
  for (auto& f : flows) f->rtoTick();
}

void Engine::registerTcpFd(int fd, std::shared_ptr<TcpFlow> flow) {
  struct epoll_event ev;
  memset(&ev, 0, sizeof(ev));
  ev.events = EPOLLIN;
  ev.data.fd = fd;
  {
    std::lock_guard<std::mutex> lock(flowsMu_);
    tcpByFd_[fd] = flow;
  }
  epoll_ctl(epfd_, EPOLL_CTL_ADD, fd, &ev);
}

void Engine::registerUdpFd(int fd, std::shared_ptr<UdpFlow> flow) {
  struct epoll_event ev;
  memset(&ev, 0, sizeof(ev));
  ev.events = EPOLLIN;
  ev.data.fd = fd;
  {
    std::lock_guard<std::mutex> lock(flowsMu_);
    udpByFd_[fd] = flow;
  }
  epoll_ctl(epfd_, EPOLL_CTL_ADD, fd, &ev);
}

void Engine::wantWriteFd(int fd, bool wantWrite) {
  if (epfd_ < 0 || fd < 0) return;
  struct epoll_event ev;
  memset(&ev, 0, sizeof(ev));
  ev.events = EPOLLIN | (wantWrite ? EPOLLOUT : 0);
  ev.data.fd = fd;
  epoll_ctl(epfd_, EPOLL_CTL_MOD, fd, &ev);
}

void Engine::pauseReadFd(int fd) {
  if (epfd_ < 0 || fd < 0) return;
  struct epoll_event ev;
  memset(&ev, 0, sizeof(ev));
  ev.events = EPOLLOUT;  // 只留写事件（有写缓冲时），暂停读
  ev.data.fd = fd;
  epoll_ctl(epfd_, EPOLL_CTL_MOD, fd, &ev);
}

void Engine::resumeReadFd(int fd) {
  if (epfd_ < 0 || fd < 0) return;
  struct epoll_event ev;
  memset(&ev, 0, sizeof(ev));
  ev.events = EPOLLIN;
  ev.data.fd = fd;
  epoll_ctl(epfd_, EPOLL_CTL_MOD, fd, &ev);
}

void Engine::probeLoop() {
  while (true) {
    {
      std::unique_lock<std::mutex> lock(probeMu_);
      probeCv_.wait_for(lock, std::chrono::milliseconds(kProbeIntervalMs),
                        [this] { return !running_ || probeWake_; });
      probeWake_ = false;
      if (!running_) return;
      if (probeInFlight_) continue;  // 上一次探测未完成，跳过本轮
      probeInFlight_ = true;
    }

    // 探测目标：当前服务器自身（VPS 侧经 trojan CONNECT 到自己的
    // trojan 端口，连接建立即证明 手机→VPS 的 TCP/TLS/认证全链路可用）。
    std::string host;
    int port = 443;
    if (!splitHostPort(client_.currentServer(), host, port, 443)) {
      host = client_.currentServer();
      port = 443;
    }
    std::string err;
    auto s = client_.openTcp(host, port, err, kProbeTimeoutMs);
    if (s) {
      // openTcp 成功内部已 recordOk：清零失败计数，kill switch 放行。
      log("tunnel probe ok " + client_.currentServer());
      s->close();
    } else {
      log("tunnel probe fail: " + err);
    }

    {
      std::lock_guard<std::mutex> lock(probeMu_);
      probeInFlight_ = false;
    }
  }
}

void Engine::notifyNetworkChanged() {
  // 网络切换：旧网络上的流全部失效。**只置标志**，实际清流由引擎线程
  // tick 执行 —— 在 NAPI 线程逐个 close() join worker（高负载时最长
  // 15s）会卡死 JS 主线程，被系统冻结检测杀进程（实测网络切换 + 高
  // 负载时扩展死亡、VPN 消失）。
  networkChanged_ = true;
  // 网络切换后旧失败计数作废：清零（退出冷却）+ 立即探测。
  client_.resetHealth();
  {
    std::lock_guard<std::mutex> lock(probeMu_);
    probeWake_ = true;
  }
  probeCv_.notify_all();
}

void Engine::handleNetworkChanged() {
  // 引擎线程：清空所有流（close 会 join 连接中的 worker，但引擎线程
  // 阻塞不卡 JS 主线程；worker 的 stream close 会唤醒其阻塞读）。
  std::vector<std::shared_ptr<TcpFlow>> tcps;
  std::vector<std::shared_ptr<UdpFlow>> udps;
  {
    std::lock_guard<std::mutex> lock(flowsMu_);
    for (auto& kv : tcpFlows_) tcps.push_back(kv.second);
    for (auto& kv : udpFlows_) udps.push_back(kv.second);
    tcpFlows_.clear();
    udpFlows_.clear();
    tcpActive_ = 0;
    udpActive_ = 0;
  }
  for (auto& f : tcps) f->close();  // 内部对手机侧 RST
  for (auto& f : udps) f->close();
  log("network changed, reset " + std::to_string(tcps.size()) + " tcp + " +
      std::to_string(udps.size()) + " udp flows");
}

void Engine::clearDnsCache() {
  dnsCache_.clear();
  std::lock_guard<std::mutex> lock(dnsMu_);
  forceTunnelIps_.clear();
  ipDomains_.clear();
}

bool Engine::handlePacket(const uint8_t* pkt, size_t len) {
  ParsedIp ip;
  if (!parseIpv4(pkt, len, ip) && !parseIpv6(pkt, len, ip)) {
    return false;
  }
  if (ip.moreFrags || ip.fragOffset != 0) {
    // 分片：缓存等待重组；完整后按原载荷继续分发。
    std::vector<uint8_t> whole;
    if (!fragReasm_.feed(ip, ip.payload, ip.payloadLen, whole, steadyNowMs())) {
      return true;  // 尚未完整：已缓存，不算丢弃
    }
    // 重组完成：用首片信息分发（src/dst/proto 各片一致）。
    if (ip.proto == kProtoTCP) {
      handleTcpPacket(ip, whole.data(), whole.size());
    } else if (ip.proto == kProtoUDP) {
      handleUdpPacket(ip, whole.data(), whole.size());
    } else {
      return false;
    }
    return true;
  }
  if (ip.proto == kProtoTCP) {
    handleTcpPacket(ip, ip.payload, ip.payloadLen);
    return true;
  } else if (ip.proto == kProtoUDP) {
    handleUdpPacket(ip, ip.payload, ip.payloadLen);
    return true;
  } else if (ip.proto == kProtoICMP) {
    handleIcmpPacket(ip, ip.payload, ip.payloadLen);
    return true;
  } else if (ip.proto == kProtoICMP6) {
    handleIcmpPacket(ip, ip.payload, ip.payloadLen);
    return true;
  }
  return false;
}

void Engine::handleIcmpPacket(const ParsedIp& ip, const uint8_t* data, size_t len) {
  IcmpPacket icmp;
  if (!parseIcmp(data, len, icmp)) return;

  if (icmp.type == 8 && icmp.code == 0) {
    // ICMP echo request：本机回 echo reply（连通性探测，源/目的交换）。
    auto reply = buildIcmpEchoReply(data, len);
    if (reply.empty()) return;
    sendL4Packet(ip.dst, ip.src, kProtoICMP, reply.data(), reply.size());
    return;
  }
  if (icmp.type == 128 && icmp.code == 0) {
    // ICMPv6 echo request → reply（校验和含伪首部）。
    auto reply = buildIcmp6EchoReply(ip.dst, ip.src, data, len);
    if (reply.empty()) return;
    sendL4Packet(ip.dst, ip.src, kProtoICMP6, reply.data(), reply.size());
    return;
  }

  if ((icmp.type == 3 || icmp.type == 11) && icmp.payloadLen >= 20) {
    // 错误报告（目的不可达 / TTL 超时，含 "需要分片" PTB）：
    // payload 以内嵌的原始 IP 头开始。若该包属于本 VPN 的手机流量
    // （内嵌头 src == 手机），原样转发给手机 —— 手机据此做 PMTU 收缩
    // 或立即感知连接失败，不再傻等超时。
    ParsedIp inner;
    if (parseIpv4(icmp.payload, icmp.payloadLen, inner) && inner.src == ip.dst) {
      sendL4Packet(ip.src, ip.dst, kProtoICMP, data, len);
    }
  }
}

void Engine::handleTcpPacket(const ParsedIp& ip, const uint8_t* data, size_t len) {
  TcpSegment seg;
  if (!parseTcp(data, len, seg)) return;
  std::string key = tcpKey(ip.src, seg.sport, ip.dst, seg.dport);
  std::shared_ptr<TcpFlow> flow;
  {
    std::lock_guard<std::mutex> lock(flowsMu_);
    auto it = tcpFlows_.find(key);
    if (it != tcpFlows_.end()) {
      flow = it->second;
    } else if ((seg.flags & kFlagSYN) != 0) {
      if (tcpFlows_.size() >= kMaxTcpFlows) {
        // 流数超限：RST 拒绝新流（客户端会自动重试，老流退场后恢复），
        // 防止每流 2 线程 + 1MB 队列把进程内存/线程数推爆、被系统
        // 低内存回收整进程杀掉（VPN 消失 = 所有 App 都不能翻墙）。
        packetsDropped_++;
        log("tcp flow limit hit " + addrToString(ip.dst) + ":" +
            std::to_string(seg.dport) + ", rst new flow");
        auto rst = buildTcpSegment(ip.dst, ip.src, seg.dport, seg.sport,
                                   0, seg.seq + 1, kFlagRST | kFlagACK, 0,
                                   {}, nullptr, 0);
        sendL4Packet(ip.dst, ip.src, kProtoTCP, rst.data(), rst.size());
        return;
      }
      flow = std::make_shared<TcpFlow>(this, ip.src, seg.sport, ip.dst, seg.dport);
      tcpFlows_[key] = flow;
      tcpActive_ = (int64_t)tcpFlows_.size();
    }
  }
  if (flow) {
    flow->handleSegment(data, len);
  }
}

void Engine::handleUdpPacket(const ParsedIp& ip, const uint8_t* data, size_t len) {
  UdpPacket udp;
  if (!parseUdp(data, len, udp)) return;

  if (udp.dport == 53) {
    // TTL 缓存命中：直接回缓存（ID 改写为本次查询），不再创建隧道流。
    std::vector<uint8_t> resp;
    std::string qname;
    uint16_t qtype = 0;
    if (dnsParseFirstQuestion(udp.payload, udp.payloadLen, qname) &&
        dnsParseQuestionType(udp.payload, udp.payloadLen, qtype)) {
      uint16_t queryId = (uint16_t)(((uint16_t)udp.payload[0] << 8) | udp.payload[1]);
      if (dnsCache_.lookup(qname, qtype, queryId, resp)) {
        sendUdpToClient(ip.src, udp.sport, ip.dst, udp.dport, resp.data(), resp.size());
        addBytesDown(resp.size());  // DNS 响应发给客户端 = 下载
        log("dns cache hit " + qname);
        return;
      }
    }
  }

  // PAC 命中的域名：DNS 查询改走 VPS 出口的 Google DNS（8.8.8.8），
  // 避免本地路由器 DNS 返回污染/国内 CDN 地址。
  std::string key = udpKey(ip.src, udp.sport);
  Addr remoteIp = ip.dst;
  uint16_t remotePort = udp.dport;
  Addr replyIp = ip.dst;
  uint16_t replyPort = udp.dport;
  if (udp.dport == 53) {
    std::string qname;
    if (dnsParseFirstQuestion(udp.payload, udp.payloadLen, qname) && pacIsProxyDomain(qname)) {
      key = "pdns:" + key;
      remoteIp = ipv4ToAddr(ipv4FromString("8.8.8.8"));
      remotePort = 53;
      log("dns redirect " + qname + " -> 8.8.8.8");
    }
  }

  std::shared_ptr<UdpFlow> flow;
  {
    std::lock_guard<std::mutex> lock(flowsMu_);
    auto it = udpFlows_.find(key);
    if (it != udpFlows_.end()) {
      flow = it->second;
    } else {
      // DNS(53) 豁免：QUIC 类 App 把流占满时，DNS 查询必须仍能创建
      // 新流，否则所有新域名解析被丢 → 网页全打不开（雪上加霜）。
      if (udp.dport != 53 && udpFlows_.size() >= kMaxUdpFlows) {
        // QUIC 类 App（X/视频）会开大量 UDP 会话：每流一个线程 + 一条
        // TLS 连接。超限丢包（UDP 无连接语义，App 会自动重发）。
        packetsDropped_++;
        log("udp flow limit hit " + addrToString(ip.dst) + ":" +
            std::to_string(udp.dport) + ", drop");
        return;
      }
      flow = std::make_shared<UdpFlow>(this, key, ip.src, udp.sport, remoteIp, remotePort);
      udpFlows_[key] = flow;
      flow->start();
      udpActive_ = (int64_t)udpFlows_.size();
    }
  }
  if (udp.dport == 53 && key.rfind("pdns:", 0) == 0) {
    flow->setReplySource(replyIp, replyPort);
  }
  flow->sendPayload(udp.payload, udp.payloadLen);
}

void Engine::sendTcpSegment(const Addr& srcIp, const Addr& dstIp, uint16_t sport,
                            uint16_t dport, uint32_t seq, uint32_t ack, uint8_t flags,
                            uint16_t window, const std::vector<uint8_t>& options,
                            const uint8_t* payload, size_t payloadLen) {
  auto seg = buildTcpSegment(srcIp, dstIp, sport, dport, seq, ack, flags, window,
                             options, payload, payloadLen);
  if (seg.empty()) return;
  sendL4Packet(srcIp, dstIp, kProtoTCP, seg.data(), seg.size());
}

void Engine::sendUdpToClient(const Addr& clientIp, uint16_t clientPort,
                             const Addr& remoteIp, uint16_t remotePort,
                             const uint8_t* payload, size_t payloadLen) {
  auto udp = buildUdpPacket(remoteIp, clientIp, remotePort, clientPort, payload, payloadLen);
  if (udp.empty()) return;
  sendL4Packet(remoteIp, clientIp, kProtoUDP, udp.data(), udp.size());
}

void Engine::sendL4Packet(const Addr& srcIp, const Addr& dstIp, uint8_t proto,
                          const uint8_t* payload, size_t payloadLen) {
  std::vector<uint8_t> ip;
  if (srcIp.v4 && dstIp.v4) {
    uint32_t s = 0, d = 0;
    memcpy(&s, srcIp.bytes, 4);
    memcpy(&d, dstIp.bytes, 4);
    ip = buildIpv4Packet(s, d, proto, payload, payloadLen);
  } else {
    ip = buildIpv6Packet(srcIp, dstIp, proto, payload, payloadLen);
  }
  if (ip.empty()) return;
  std::lock_guard<std::mutex> lock(writeMu_);
  if (tunFd_ < 0) return;
  size_t off = 0;
  while (off < ip.size()) {
    ssize_t n = write(tunFd_, ip.data() + off, ip.size() - off);
    if (n <= 0) {
      if (n < 0 && errno == EINTR) continue;
      if (n < 0 && errno == EBADF) {
        // tun 接口被系统撤销（实测 isBlocking=true 时进程存活但 tun 消失）：
        // 计入写丢弃，触发路由失效检测 → UI 重建。
        packetsDropped_++;
        tunWriteDrops_++;
        return;
      }
      if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
        // 手机侧读慢（tun 缓冲满）：有界等待（最多 50ms）后仍失败才
        // 丢弃。**不能立即丢弃**：系统的 INTERNET 探测响应（connectivity
        // check）被丢会导致系统周期性判定 VPN 无网络并杀进程（实测
        // 连接约 3 分钟被杀）。有界等待避免无限阻塞死锁（macOS 共享
        // 缓冲场景：等待后 test 读走数据即可恢复）。
        bool wrote = false;
        for (int i = 0; i < 50; i++) {
          usleep(1000);
          n = write(tunFd_, ip.data() + off, ip.size() - off);
          if (n > 0) {
            off += (size_t)n;
            wrote = true;
            break;
          }
          if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
            break;
          }
        }
        if (!wrote) {
          packetsDropped_++;
          tunWriteDrops_++;
          return;
        }
        continue;
      }
      break;
    }
    off += (size_t)n;
  }
}

static std::string escapeJsonString(const std::string& s) {
  std::string out;
  for (char c : s) {
    switch (c) {
      case '"': out += "\\\""; break;
      case '\\': out += "\\\\"; break;
      case '\n': out += "\\n"; break;
      case '\r': out += "\\r"; break;
      default: out += c;
    }
  }
  return out;
}

void Engine::configureUdpRelay(bool enabled, const std::string& addr, const std::string& token) {
  std::lock_guard<std::mutex> lock(udpRelayMu_);
  udpRelayEnabled_ = enabled;
  udpRelayAddr_ = addr;
  udpRelayToken_ = token;
}

void Engine::copyUdpRelayConfig(std::string& addr, std::string& token) {
  std::lock_guard<std::mutex> lock(udpRelayMu_);
  addr = udpRelayAddr_;
  token = udpRelayToken_;
}

bool Engine::useUdpRelay(const Addr& dstIp) {
  if (!udpRelayEnabled_) return false;
  if (isPrivateAddr(dstIp)) return false;
  return !udpRelayAddr_.empty();
}

bool Engine::useDirect(const Addr& dstIp) {
  // 内网地址（含路由器 DNS）始终直连，避免全局模式下把 LAN 流量
  // 送进隧道导致 DNS/局域网服务失效。
  if (isPrivateAddr(dstIp)) return true;
  // 全局代理模式：一切非内网流量走隧道（split=false）。
  if (!cfg_.split) return false;
  // 分流模式：PAC 强制隧道 → 隧道；**国内 IP → 直连；国外 IP → 隧道**。
  // （旧逻辑"PAC 未命中 = 直连"导致不在 PAC 的国外 CDN/服务直连被墙
  // —— 实测视频 CDN 被直连后播放器反复重置，5%→0%。）
  {
    std::lock_guard<std::mutex> lock(dnsMu_);
    auto it = forceTunnelIps_.find(addrToString(dstIp));
    if (it != forceTunnelIps_.end()) return false;
  }
  if (dstIp.v4) {
    uint32_t ip4 = 0;
    memcpy(&ip4, dstIp.bytes, 4);
    if (geoipIsCN(ip4)) {
      return true;  // 国内 IP 直连（保证国内 App 速度）
    }
  }
  // 国外 IP（含 IPv6 无 geoip 表）：走隧道。
  return false;
}

void Engine::observeDnsResponse(const uint8_t* pkt, size_t len) {
  std::string domain;
  std::vector<uint32_t> ips;
  if (!dnsParseFirstQuestion(pkt, len, domain)) {
    return;
  }
  // 存入 TTL 缓存（无 A 记录的 NXDOMAIN/CNAME 也做短缓存防抖）。
  uint16_t qtype = 0;
  uint32_t ttl = 0;
  if (dnsParseQuestionType(pkt, len, qtype)) {
    uint32_t minTtl = 0;
    if (dnsParseMinTtl(pkt, len, minTtl)) ttl = minTtl;
    dnsCache_.store(domain, qtype, std::vector<uint8_t>(pkt, pkt + len), ttl);
  }
  dnsExtractARecords(pkt, len, ips);
  std::vector<Addr> ips6;
  dnsExtractAaaaRecords(pkt, len, ips6);
  {
    std::lock_guard<std::mutex> lock(recentMu_);
    bool found = false;
    for (auto& r : recentDomains_) {
      if (r.domain == domain) {
        r.at = (int64_t)time(nullptr);
        found = true;
        break;
      }
    }
    if (!found) {
      recentDomains_.push_back({domain, (int64_t)time(nullptr)});
      if (recentDomains_.size() > 100) recentDomains_.erase(recentDomains_.begin());
    }
  }

  bool proxy = pacIsProxyDomain(domain);
  std::lock_guard<std::mutex> lock(dnsMu_);
  for (uint32_t ip : ips) {
    std::string key = ipv4ToString(ip);
    ipDomains_[key] = domain;
    if (proxy) {
      forceTunnelIps_[key] = true;
    } else {
      forceTunnelIps_.erase(key);
    }
  }
  for (const Addr& a : ips6) {
    std::string key = addrToString(a);
    ipDomains_[key] = domain;
    if (proxy) {
      forceTunnelIps_[key] = true;
    } else {
      forceTunnelIps_.erase(key);
    }
  }
  std::string ipList;
  for (size_t i = 0; i < ips.size(); i++) {
    if (i > 0) ipList += ",";
    ipList += ipv4ToString(ips[i]);
  }
  for (size_t i = 0; i < ips6.size(); i++) {
    if (!ipList.empty()) ipList += ",";
    ipList += addrToString(ips6[i]);
  }
  log("dns " + domain + (proxy ? " pac=proxy" : " pac=direct") + " ips=" +
      std::to_string(ips.size() + ips6.size()) + " [" + ipList + "]");
}

void Engine::recordFailed(const Addr& dstIp, uint16_t dstPort) {
  std::string domain;
  {
    std::lock_guard<std::mutex> lock(dnsMu_);
    auto it = ipDomains_.find(addrToString(dstIp));
    if (it != ipDomains_.end()) domain = it->second;
  }
  std::lock_guard<std::mutex> lock(failedMu_);
  for (auto& e : failed_) {
    if (e.ip == dstIp && e.port == dstPort && e.domain == domain) {
      e.at = (int64_t)time(nullptr);
      return;
    }
  }
  failed_.push_back({dstIp, dstPort, domain, (int64_t)time(nullptr)});
  if (failed_.size() > 120) failed_.erase(failed_.begin());
}

std::string Engine::failedListJson() {
  std::lock_guard<std::mutex> lock(failedMu_);
  std::string json = "[";
  for (size_t i = 0; i < failed_.size(); i++) {
    if (i > 0) json += ",";
    json += "{\"ip\":\"" + addrToString(failed_[i].ip) +
            "\",\"port\":" + std::to_string(failed_[i].port) +
            ",\"domain\":\"" + escapeJsonString(failed_[i].domain) +
            "\",\"at\":" + std::to_string(failed_[i].at) + "}";
  }
  json += "]";
  return json;
}

std::string Engine::recentDomainsJson() {
  std::lock_guard<std::mutex> lock(recentMu_);
  std::string json = "[";
  for (size_t i = 0; i < recentDomains_.size(); i++) {
    if (i > 0) json += ",";
    json += "{\"domain\":\"" + escapeJsonString(recentDomains_[i].domain) +
            "\",\"at\":" + std::to_string(recentDomains_[i].at) + "}";
  }
  json += "]";
  return json;
}

void Engine::log(const std::string& line) {
#ifdef DSH_OHOS
  if (logFn_) {
    logFn_(line);
  } else {
    OH_LOG_INFO(LOG_APP, "%{public}s", line.c_str());
  }
#else
  if (logFn_) logFn_(line);
#endif
}

void Engine::removeTcpFlow(const std::string& key) {
  std::lock_guard<std::mutex> lock(flowsMu_);
  tcpFlows_.erase(key);
  tcpActive_ = (int64_t)tcpFlows_.size();
}

void Engine::removeUdpFlow(const std::string& key) {
  std::lock_guard<std::mutex> lock(flowsMu_);
  udpFlows_.erase(key);
  udpActive_ = (int64_t)udpFlows_.size();
}

void Engine::reapIdleUdpFlows() {
  // 30s 无流量的 UDP 流回收（QUIC/DNS 长挂会永久占流）。
  constexpr uint64_t kIdleTimeoutUs = 30ULL * 1000 * 1000;
  std::vector<std::shared_ptr<UdpFlow>> expired;
  {
    std::lock_guard<std::mutex> lock(flowsMu_);
    for (auto& kv : udpFlows_) {
      if (kv.second->idleUs() > kIdleTimeoutUs) expired.push_back(kv.second);
    }
  }
  for (auto& f : expired) {
    log("udp idle timeout, drop flow");
    f->close();
    removeUdpFlow(f->key());
  }
}

}  // namespace dc
