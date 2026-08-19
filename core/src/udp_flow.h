#pragma once

#include <atomic>
#include <cstdint>
#include <deque>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include "packet.h"
#include "stream.h"

namespace dc {

class Engine;

// 一条 TUN UDP 流：手机 src -> 固定远端 dst。每个 flow 对应一条
// Trojan UDP 关联（一条 TCP/TLS 流上承载 UDP 帧）。
class UdpFlow : public std::enable_shared_from_this<UdpFlow> {
 public:
  UdpFlow(Engine* engine, const std::string& key, const Addr& clientIp, uint16_t clientPort,
          const Addr& remoteIp, uint16_t remotePort);
  ~UdpFlow();

  void start();
  void setReplySource(const Addr& replyIp, uint16_t replyPort);
  void sendPayload(const uint8_t* data, size_t len);
  // 数据面事件回调（引擎 epoll 线程）：远端 fd 可读 → 读一帧发回手机。
  void onRemoteReadable();
  // 远端 fd 可写：flush outBuf_（写背压缓冲）。
  void onRemoteWritable();
  void close();
  bool isClosed() const { return closed_; }
  // 空闲回收：距最近一次流量收发的时间（us），0 表示从未活跃。
  uint64_t idleUs() const;
  const std::string& key() const { return key_; }
  int fd() const;

 private:
  void workerMain();
  void removeSelf();
  void flushOutBuf();

  Engine* engine_;
  std::string key_;
  Addr clientIp_;
  uint16_t clientPort_;
  Addr remoteIp_;
  uint16_t remotePort_;
  Addr replyIp_;
  uint16_t replyPort_;

  std::atomic<uint64_t> lastActiveUs_{0};

  std::mutex mu_;
  bool started_ = false;
  bool established_ = false;
  bool closed_ = false;
  std::unique_ptr<UdpStream> stream_;
  std::mutex sendMu_;
  std::deque<std::vector<uint8_t>> pending_;   // 连接建立前的待发报文
  std::deque<std::vector<uint8_t>> outBuf_;    // 写背压缓冲（EPOLLOUT 驱动）
  bool fdRegistered_ = false;                  // 远端 fd 是否已注册 epoll（sendMu_ 保护）
  std::thread worker_;
};

}  // namespace dc
