#include "udp_flow.h"

#include <chrono>
#include <poll.h>
#include <unistd.h>
#include <memory>
#include <string>

#include "direct_stream.h"
#include "engine.h"
#include "udp_relay.h"

namespace dc {

static uint64_t nowUs() {
  return (uint64_t)std::chrono::duration_cast<std::chrono::microseconds>(
             std::chrono::steady_clock::now().time_since_epoch())
      .count();
}

UdpFlow::UdpFlow(Engine* engine, const std::string& key, const Addr& clientIp,
                 uint16_t clientPort, const Addr& remoteIp, uint16_t remotePort)
    : engine_(engine),
      key_(key),
      clientIp_(clientIp),
      clientPort_(clientPort),
      remoteIp_(remoteIp),
      remotePort_(remotePort),
      replyIp_(remoteIp),
      replyPort_(remotePort) {
  lastActiveUs_.store(nowUs(), std::memory_order_relaxed);
}

uint64_t UdpFlow::idleUs() const {
  uint64_t now = nowUs();
  uint64_t last = lastActiveUs_.load(std::memory_order_relaxed);
  if (last == 0) return UINT64_MAX;
  return now > last ? now - last : 0;
}

UdpFlow::~UdpFlow() {
  close();
}

void UdpFlow::start() {
  std::lock_guard<std::mutex> lock(mu_);
  if (started_ || closed_) return;
  started_ = true;
  worker_ = std::thread([this] { workerMain(); });
}

void UdpFlow::workerMain() {
  // 线程创建到调度有延迟：对象可能已进入析构（close() join 等待本线程），
  // weak 已过期时直接退出，否则 shared_from_this 抛 bad_weak_ptr。
  std::shared_ptr<UdpFlow> self;
  try {
    self = shared_from_this();
  } catch (const std::bad_weak_ptr&) {
    return;
  }
  std::string err;
  std::string mode = "tunnel";
  std::unique_ptr<UdpStream> stream;
  // pdns 流（PAC 域名 DNS 重定向到 8.8.8.8）必须走隧道，不能因
  // “默认直连”策略被当普通 DNS 直连（国内网络直连 8.8.8.8 会被劫持）。
  bool forceTunnel = key_.rfind("pdns:", 0) == 0;
  if (remoteIp_.v4 && remotePort_ != 53 && engine_->useUdpRelay(remoteIp_)) {
    std::string addr;
    std::string token;
    engine_->copyUdpRelayConfig(addr, token);
    auto relay = std::make_unique<UdpRelayStream>();
    // 自定义 UDP 中继协议只支持 IPv4 目标。
    if (relay->open(addr, token, ipv4FromString(addrToString(remoteIp_)), remotePort_,
                    err)) {
      stream = std::move(relay);
      mode = "udprelay";
    }
  } else if (!forceTunnel && engine_->useDirect(remoteIp_)) {
    auto direct = std::make_unique<DirectUdpStream>();
    if (direct->open(addrToString(remoteIp_), remotePort_, err)) {
      stream = std::move(direct);
      mode = "direct";
    }
  } else if (engine_->tunnelBlocked()) {
    // kill switch：本应走隧道的 UDP（含 pdns 流）丢弃，不放行直连。
    err = "kill switch: tunnel down";
  } else {
    stream = engine_->trojanClient()->openUdp(addrToString(remoteIp_), remotePort_, err);
    if (remotePort_ == 53) mode = "dnstunnel";
  }
  {
    std::lock_guard<std::mutex> lock(mu_);
    if (closed_) return;
    if (!stream) {
      closed_ = true;
    } else {
      stream_ = std::move(stream);
      established_ = true;
    }
  }
  if (!established_) {
    engine_->log("udp open failed " + addrToString(remoteIp_) + ":" +
                 std::to_string(remotePort_) + " " + err);
    engine_->recordFailed(remoteIp_, remotePort_);
    removeSelf();
    return;
  }

  engine_->log("udp flow up " + addrToString(remoteIp_) + ":" + std::to_string(remotePort_) +
               " " + mode);

  // 连接阶段完成：注册 fd 到引擎 epoll，worker 线程退出（不再常驻）。
  // pending_ 数据转 outBuf_，由引擎 EPOLLOUT 驱动 flush。
  {
    std::lock_guard<std::mutex> lock(sendMu_);
    while (!pending_.empty()) {
      outBuf_.emplace_back(std::move(pending_.front()));
      pending_.pop_front();
    }
    int f = stream_->fd();
    if (f >= 0) {
      engine_->registerUdpFd(f, self);
      fdRegistered_ = true;
    } else {
      closed_ = true;
    }
  }
  if (closed_) {
    removeSelf();
    return;
  }
  onRemoteWritable();  // flush outBuf_
  // 立即读一次：flush 后 mock 回显可能在毫秒级到达，不等 epoll 事件
  // （连接刚建立的窗口内注册竞态可能漏事件）。
  onRemoteReadable();
}

void UdpFlow::setReplySource(const Addr& replyIp, uint16_t replyPort) {
  std::lock_guard<std::mutex> lock(mu_);
  replyIp_ = replyIp;
  replyPort_ = replyPort;
}

void UdpFlow::sendPayload(const uint8_t* data, size_t len) {
  if (len == 0 || len > 65507) return;
  lastActiveUs_.store(nowUs(), std::memory_order_relaxed);
  std::lock_guard<std::mutex> lock(sendMu_);
  {
    std::lock_guard<std::mutex> ml(mu_);
    if (closed_) return;
    engine_->addBytesUp(len);  // 客户端数据 → 远端 = 上传
  }
  if (!established_ || !stream_) {
    if (pending_.size() < 16) {
      pending_.emplace_back(data, data + len);
    }
    return;
  }
  // 非阻塞写：入缓冲 + flush；背压（want）时引擎注册 EPOLLOUT，
  // onRemoteWritable 接力 —— 引擎线程永不阻塞。
  if (outBuf_.size() < 64) {
    outBuf_.emplace_back(data, data + len);
  } else {
    engine_->log("udp out buffer overflow, drop " + std::to_string(len) + "B");
  }
  flushOutBuf();
}

void UdpFlow::flushOutBuf() {
  while (!outBuf_.empty()) {
    if (!established_ || !stream_) return;
    std::string err;
    if (!stream_->writePacket(outBuf_.front().data(), outBuf_.front().size(), err)) {
      if (err == "want") {
        if (fdRegistered_) engine_->wantWriteFd(stream_->fd(), true);
        return;
      }
      // 写失败（连接断开等）：丢弃缓冲，等读侧 EOF 触发清理。
      engine_->log("udp write failed: " + err);
      outBuf_.clear();
      return;
    }
    outBuf_.pop_front();
  }
}

void UdpFlow::onRemoteWritable() {
  flushOutBuf();
}

void UdpFlow::onRemoteReadable() {
  // 引擎 epoll 线程：远端报文 → 回给手机。
  std::vector<uint8_t> payload;
  while (true) {
    UdpStream* cur;
    {
      std::lock_guard<std::mutex> lock(mu_);
      if (closed_) return;
      cur = stream_.get();
    }
    int n = cur->readPacket(payload);
    if (n == kWantRead) return;
    if (n == kWantWrite) {
      engine_->wantWriteFd(stream_->fd(), true);
      return;
    }
    if (n <= 0) {
      // EOF/错误：流结束。
      if (n == 0 && engine_->hasLog()) {
        engine_->log("udp remote eof, drop flow");
      }
      close();
      removeSelf();
      return;
    }
    lastActiveUs_.store(nowUs(), std::memory_order_relaxed);
    if (remotePort_ == 53) {
      engine_->observeDnsResponse(payload.data(), payload.size());
    }
    engine_->addBytesDown((size_t)n);  // 远端数据 → 客户端 = 下载
    engine_->sendUdpToClient(clientIp_, clientPort_, replyIp_, replyPort_,
                             payload.data(), payload.size());
  }
}

int UdpFlow::fd() const {
  if (stream_ == nullptr) return -1;
  return stream_->fd();
}

void UdpFlow::removeSelf() {
  engine_->removeUdpFlow(key_);
}

void UdpFlow::close() {
  {
    std::lock_guard<std::mutex> lock(mu_);
    closed_ = true;
  }
  if (stream_) stream_->close();
  if (worker_.joinable()) {
    if (worker_.get_id() == std::this_thread::get_id()) {
      worker_.detach();
    } else {
      worker_.join();
    }
  }
}

}  // namespace dc
