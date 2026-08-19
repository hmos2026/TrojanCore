#pragma once

#include <atomic>
#include <cstdint>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

#include "stream.h"
#include "tls_stream.h"

namespace dc {

// Trojan TCP 直连流：一条 TLS 连接只承载一条 TCP 流（trojan 协议原生模式）。
// 不发 smux mux 头 —— xray 的 trojan inbound 不支持 mux（实测收到
// 0x7f MUX_CONN 头立即断开连接），原 mux 会话路径导致每次 TCP 连接
// 必死 → recordFail → kill switch 锁死全部流量。单连接模式对
// xray / trojan-go 全兼容。
class TrojanTcpStream : public ByteStream {
 public:
  explicit TrojanTcpStream(std::unique_ptr<TlsStream> tls) : tls_(std::move(tls)) {}
  int read(void* buf, size_t len) override { return tls_->read(buf, len); }
  int write(const void* buf, size_t len) override { return tls_->write(buf, len); }
  int fd() const override { return tls_->fd(); }
  bool writeAll(const void* buf, size_t len, std::string& err) override {
    return tls_->writeAll(buf, len, err);
  }
  void close() override { tls_->close(); }
  void closeWrite() override { tls_->closeWrite(); }

 private:
  std::unique_ptr<TlsStream> tls_;
};

class TrojanUdpStream : public UdpStream {
 public:
  TrojanUdpStream(std::unique_ptr<TlsStream> tls, std::string host, int port);
  // 发送一帧到关联的远端（关联建立时目标固定）。
  // false + err=="want" = 需等 EPOLLOUT 重试（调用方缓冲报文）。
  bool writePacket(const void* payload, size_t len, std::string& err) override;
  // 读取一帧：>0 报文长度 / 0 EOF / kWantRead / kWantWrite / <0 协议错误。
  // 帧解析为状态机（atyp→addr→len→CRLF→payload 分步读），数据面由
  // 引擎 epoll 驱动，不依赖阻塞 readExact。
  int readPacket(std::vector<uint8_t>& out) override;
  int fd() const override { return tls_->fd(); }
  void close() override { tls_->close(); }

 private:
  // 帧解析状态：-1=空闲(读下一帧头) 0=正在读 atyp+addr 1=正在读 len
  // 2=正在读 CRLF 3=正在读 payload。
  int frameState_ = -1;
  int need_ = 0;              // 当前阶段还需读取的字节数
  size_t skip_ = 0;           // 地址段字节数（0x03 时先读长度字节再定）
  uint32_t payloadLen_ = 0;   // 报文长度（len 阶段解析后暂存）
  std::vector<uint8_t> frame_;  // 已读帧数据（atyp+addr+len+CRLF）
  std::unique_ptr<TlsStream> tls_;
  std::vector<uint8_t> remoteHeader_;
};

// Trojan TCP/UDP 客户端。TCP 走单连接直连（每流一条 TLS，trojan 原生
// 协议）；UDP 走 trojan UDP 关联（与 TCP 相互独立）。
//
// 健康度（供 kill switch）：tunnelHealthy() = 连续失败次数 < kFailThreshold。
// 单次失败不拦截（下次连接照常重试，成功即恢复）；连续 kFailThreshold 次
// 失败判定隧道不可用，kill switch 拦截 + 进入冷却（kFailCoolMs 内快速失败），
// 冷却到期自动重试 —— 断线自动恢复，且不存在“拦截后无尝试 → 永不恢复”
// 的死锁（旧实现按 lastOk/lastFail 时间戳判定，任何单次失败即锁死全部流量）。
class TrojanClient {
 public:
  static constexpr int kFailThreshold = 3;       // 连续失败判定隧道不可用
  static constexpr int64_t kFailCoolMs = 15000;  // 冷却时长

  TrojanClient(std::string serverAddr, std::string password, std::string certPem);
  bool init(std::string& err);
  // 新建一条 trojan 直连流（TLS 握手 + trojan 头）。失败返回 nullptr。
  // timeoutMs 传 0 时使用默认 15s 超时；探测等场景可传更短超时。
  std::unique_ptr<ByteStream> openTcp(const std::string& host, int port, std::string& err,
                                      int timeoutMs = 0);
  std::unique_ptr<TrojanUdpStream> openUdp(const std::string& host, int port, std::string& err,
                                           int timeoutMs = 0);
  // 隧道是否健康（供 kill switch 判断）。初始视为健康。
  bool tunnelHealthy();
  // 重置健康度（失败计数与冷却清零）。网络变化后由引擎调用：
  // 旧计数不代表新网络，立即重置并重试，避免 kill switch 长时间误锁。
  void resetHealth();
  // 设置备用服务器列表（host:port）。若当前服务器在其中则保持选中，
  // 否则重置到列表首项。启动后调用也生效。
  void configureServers(const std::vector<std::string>& addrs);
  // 连续失败 ≥ 阈值且列表还有其它服务器时，切换到下一个（重置冷却，
  // 新服务器从零计数）。返回 true 表示发生了切换。
  bool maybeFailover();
  // 当前服务器地址（host:port），供状态展示。
  std::string currentServer();

 private:
  void recordOk();
  void recordFail();
  bool inCoolDown(std::string& err);
  void switchToLocked(size_t idx);  // 需持有 serverMu_

  std::string serverHost_;
  int serverPort_ = 443;
  std::string password_;
  std::vector<uint8_t> pin_;
  std::string sni_;  // 从证书 CN 派生（服务器 SNI 校验必需）
  int timeoutMs_ = 15000;
  std::mutex serverMu_;
  std::atomic<int> failStreak_{0};
  std::atomic<int64_t> lastFailMs_{0};  // 冷却计时用（recordFail 更新）
  // 备用服务器列表与当前选中下标（serverMu_ 保护）。
  std::vector<std::string> serverAddrs_;
  size_t serverIdx_ = 0;
};

// Trojan 首部：hex(SHA224(password)) + CRLF + cmd + SOCKS5 addr + CRLF。
std::vector<uint8_t> buildTrojanHeader(const std::string& password, uint8_t cmd,
                                       const std::string& host, int port);

}  // namespace dc
