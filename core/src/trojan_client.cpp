#include "trojan_client.h"

#include <arpa/inet.h>
#include <string.h>

#include <chrono>
#include <vector>

#include "mbedtls/sha256.h"
#include "net_util.h"

namespace dc {

static bool readExact(TlsStream* s, void* buf, size_t len) {
  uint8_t* p = static_cast<uint8_t*>(buf);
  size_t off = 0;
  while (off < len) {
    int n = s->read(p + off, len - off);
    if (n <= 0) return false;
    off += (size_t)n;
  }
  return true;
}

static void appendSocksAddr(std::vector<uint8_t>& out, const std::string& host, int port) {
  struct in_addr v4;
  struct in6_addr v6;
  if (inet_pton(AF_INET, host.c_str(), &v4) == 1) {
    out.push_back(0x01);
    const uint8_t* p = reinterpret_cast<const uint8_t*>(&v4);
    out.insert(out.end(), p, p + 4);
  } else if (inet_pton(AF_INET6, host.c_str(), &v6) == 1) {
    out.push_back(0x04);
    const uint8_t* p = reinterpret_cast<const uint8_t*>(&v6);
    out.insert(out.end(), p, p + 16);
  } else {
    out.push_back(0x03);
    out.push_back((uint8_t)(host.size() & 0xff));
    out.insert(out.end(), host.begin(), host.end());
  }
  out.push_back((uint8_t)((port >> 8) & 0xff));
  out.push_back((uint8_t)(port & 0xff));
}

std::vector<uint8_t> buildTrojanHeader(const std::string& password, uint8_t cmd,
                                       const std::string& host, int port) {
  unsigned char hash[28] = {0};
  mbedtls_sha256_context ctx;
  mbedtls_sha256_init(&ctx);
  mbedtls_sha256_starts(&ctx, 1);  // is224 = 1
  mbedtls_sha256_update(&ctx, reinterpret_cast<const unsigned char*>(password.data()),
                        password.size());
  mbedtls_sha256_finish(&ctx, hash);
  mbedtls_sha256_free(&ctx);

  std::vector<uint8_t> out;
  out.reserve(64);
  static const char* hex = "0123456789abcdef";
  for (unsigned char c : hash) {
    out.push_back((uint8_t)hex[(c >> 4) & 0xf]);
    out.push_back((uint8_t)hex[c & 0xf]);
  }
  out.push_back('\r');
  out.push_back('\n');
  out.push_back(cmd);
  appendSocksAddr(out, host, port);
  out.push_back('\r');
  out.push_back('\n');
  return out;
}

TrojanClient::TrojanClient(std::string serverAddr, std::string password, std::string certPem)
    : password_(std::move(password)) {
  if (!certPem.empty()) {
    pin_ = certPinFromPem(certPem);
    sni_ = certCommonNameFromPem(certPem);
  }
  int port = 443;
  if (!splitHostPort(serverAddr, serverHost_, port, 443)) {
    serverHost_ = serverAddr;
    port = 443;
  }
  serverPort_ = port;
}

bool TrojanClient::init(std::string& err) {
  if (pin_.empty()) {
    err = "invalid certificate pem (pin is empty)";
    return false;
  }
  return true;
}

static int64_t nowMs() {
  return std::chrono::duration_cast<std::chrono::milliseconds>(
             std::chrono::steady_clock::now().time_since_epoch())
      .count();
}

void TrojanClient::recordOk() {
  failStreak_.store(0);
}

void TrojanClient::resetHealth() {
  failStreak_.store(0);
  lastFailMs_.store(0);
}

void TrojanClient::recordFail() {
  failStreak_.fetch_add(1);
  lastFailMs_.store(nowMs());
}

bool TrojanClient::tunnelHealthy() {
  // 连续失败 < kFailThreshold 视为健康：单次失败不拦截，下次连接照常
  // 重试（成功即清零）。旧实现按时间戳比较（lastOk >= lastFail），
  // 任何单次失败都让 kill switch 拦截全部流量，且拦截后不再有隧道
  // 尝试、永远不会恢复 —— 死锁。改用连续失败计数后：
  // 失败 1-2 次不拦截 → 第 3 次起拦截 + 冷却 15s → 冷却到期自动重试。
  return failStreak_.load() < kFailThreshold;
}

bool TrojanClient::inCoolDown(std::string& err) {
  if (failStreak_.load() < kFailThreshold) return false;
  int64_t elapsed = nowMs() - lastFailMs_.load();
  if (elapsed >= kFailCoolMs) return false;  // 冷却到期，允许重试
  err = "tunnel cooling down, retry in " + std::to_string(kFailCoolMs - elapsed) + "ms";
  return true;
}

void TrojanClient::switchToLocked(size_t idx) {
  serverIdx_ = idx;
  int port = 443;
  if (!splitHostPort(serverAddrs_[idx], serverHost_, port, 443)) {
    serverHost_ = serverAddrs_[idx];
    port = 443;
  }
  serverPort_ = port;
  // pin/sni 来自证书，多服务器共用同一证书时无需重算。
}

void TrojanClient::configureServers(const std::vector<std::string>& addrs) {
  std::lock_guard<std::mutex> lock(serverMu_);
  if (addrs.empty()) return;
  std::string cur = serverHost_ + ":" + std::to_string(serverPort_);  // 已持锁
  serverAddrs_ = addrs;
  serverIdx_ = 0;
  for (size_t i = 0; i < addrs.size(); i++) {
    if (addrs[i] == cur) {
      serverIdx_ = i;
      break;
    }
  }
  // 当前地址不在新列表里：切到首项。
  if (serverAddrs_[serverIdx_] != cur) {
    switchToLocked(0);
  }
}

bool TrojanClient::maybeFailover() {
  std::lock_guard<std::mutex> lock(serverMu_);
  if (failStreak_.load() < kFailThreshold || serverAddrs_.size() <= 1) return false;
  size_t next = (serverIdx_ + 1) % serverAddrs_.size();
  if (next == serverIdx_) return false;
  switchToLocked(next);
  failStreak_.store(0);  // 新服务器从零计数，退出冷却
  return true;
}

std::string TrojanClient::currentServer() {
  std::lock_guard<std::mutex> lock(serverMu_);
  return serverHost_ + ":" + std::to_string(serverPort_);
}

std::unique_ptr<ByteStream> TrojanClient::openTcp(const std::string& host, int port,
                                                  std::string& err, int timeoutMs) {
  if (inCoolDown(err)) return nullptr;  // 冷却期快速失败，不做实际连接
  int t = timeoutMs > 0 ? timeoutMs : timeoutMs_;
  std::unique_ptr<TlsStream> tls;
  std::string serverHost;
  int serverPort;
  {
    std::lock_guard<std::mutex> lock(serverMu_);
    serverHost = serverHost_;
    serverPort = serverPort_;
  }
  tls = std::make_unique<TlsStream>();
  if (!tls->connect(serverHost, serverPort, pin_, t, err, sni_)) {
    recordFail();
    return nullptr;
  }
  // trojan 单连接：0x01 CONNECT + 目标地址。不发送 mux 头（0x7f MUX_CONN）——
  // xray 的 trojan inbound 不支持 mux，实测收到即断开；trojan-go 服务器
  // 单连接同样原生支持。mux 会话路径已移除。
  auto header = buildTrojanHeader(password_, 0x01, host, port);
  if (!tls->writeAll(header.data(), header.size(), err)) {
    recordFail();
    return nullptr;
  }
  tls->setReadTimeout(50);  // 数据面非阻塞读：50ms 无数据 → TIMEOUT → kWantRead（引擎等 EPOLLIN）
  recordOk();
  return std::make_unique<TrojanTcpStream>(std::move(tls));
}

std::unique_ptr<TrojanUdpStream> TrojanClient::openUdp(const std::string& host, int port,
                                                       std::string& err, int timeoutMs) {
  if (inCoolDown(err)) return nullptr;  // 冷却期快速失败
  int t = timeoutMs > 0 ? timeoutMs : timeoutMs_;
  auto tls = std::make_unique<TlsStream>();
  if (!tls->connect(serverHost_, serverPort_, pin_, t, err, sni_)) {
    recordFail();
    return nullptr;
  }
  auto header = buildTrojanHeader(password_, 0x03, host, port);
  if (!tls->writeAll(header.data(), header.size(), err)) {
    recordFail();
    return nullptr;
  }
  tls->setReadTimeout(50);  // 数据面非阻塞读（帧状态机靠 kWantRead 挂起）
  recordOk();
  return std::make_unique<TrojanUdpStream>(std::move(tls), host, port);
}

TrojanUdpStream::TrojanUdpStream(std::unique_ptr<TlsStream> tls, std::string host, int port)
    : tls_(std::move(tls)) {
  std::vector<uint8_t> addr;
  struct in_addr v4;
  struct in6_addr v6;
  if (inet_pton(AF_INET, host.c_str(), &v4) == 1) {
    addr.push_back(0x01);
    const uint8_t* p = reinterpret_cast<const uint8_t*>(&v4);
    addr.insert(addr.end(), p, p + 4);
  } else if (inet_pton(AF_INET6, host.c_str(), &v6) == 1) {
    addr.push_back(0x04);
    const uint8_t* p = reinterpret_cast<const uint8_t*>(&v6);
    addr.insert(addr.end(), p, p + 16);
  } else {
    addr.push_back(0x03);
    addr.push_back((uint8_t)(host.size() & 0xff));
    addr.insert(addr.end(), host.begin(), host.end());
  }
  addr.push_back((uint8_t)((port >> 8) & 0xff));
  addr.push_back((uint8_t)(port & 0xff));
  remoteHeader_ = addr;
}

bool TrojanUdpStream::writePacket(const void* payload, size_t len, std::string& err) {
  if (len > 65507) {
    err = "udp payload too large";
    return false;
  }
  // 单次拼帧：非阻塞单写（poll 预检在 TlsStream::write 内），
  // 写入不完整或等事件时由调用方缓冲重试。
  std::vector<uint8_t> frame = remoteHeader_;
  frame.push_back((uint8_t)((len >> 8) & 0xff));
  frame.push_back((uint8_t)(len & 0xff));
  frame.push_back('\r');
  frame.push_back('\n');
  frame.insert(frame.end(), static_cast<const uint8_t*>(payload),
               static_cast<const uint8_t*>(payload) + len);
  int n = tls_->write(frame.data(), frame.size());
  if (n == kWantRead || n == kWantWrite) {
    err = "want";
    return false;
  }
  if (n < 0 || (size_t)n != frame.size()) {
    err = "tls write failed";
    return false;
  }
  return true;
}

int TrojanUdpStream::readPacket(std::vector<uint8_t>& out) {
  uint8_t tmp[16];
  while (true) {
    if (frameState_ == -1) {
      // 新帧：读 1 字节 atyp。
      int n = tls_->read(tmp, 1);
      if (n == kWantRead || n == kWantWrite) return n;
      if (n <= 0) return n;  // 0 EOF / 错误
      frame_.assign(tmp, tmp + 1);
      // 地址段含 port（2B）：帧头 = atyp + addr + port + len + CRLF + payload。
      if (frame_[0] == 0x01) {
        skip_ = 4 + 2;
      } else if (frame_[0] == 0x04) {
        skip_ = 16 + 2;
      } else if (frame_[0] == 0x03) {
        // 域名：先读 1 字节长度，再读名字。skip_==0 标记"未读长度字节"。
        skip_ = 0;
        frameState_ = 0;
        need_ = 1;
        continue;
      } else {
        return -1;  // 非法 atyp
      }
      frameState_ = 0;
      need_ = (int)skip_;
    }
    if (frameState_ == 0) {
      if (frame_[0] == 0x03 && skip_ == 0) {
        // 域名长度字节（0x03 专用，首字节）。
        int n = tls_->read(tmp, 1);
        if (n == kWantRead || n == kWantWrite) return n;
        if (n <= 0) return -1;
        frame_.push_back(tmp[0]);
        skip_ = (size_t)tmp[0] + 2;  // 名字 + port
        need_ = (int)skip_;
        if (need_ == 2) {  // 空域名：只剩 port
          frameState_ = 0;
          skip_ = 2;
          need_ = 2;
          continue;
        }
        continue;
      }
      // 读地址段剩余字节（0x01:4 / 0x04:16 / 0x03:nameLen）。
      while (need_ > 0) {
        int want = need_ < (int)sizeof(tmp) ? need_ : (int)sizeof(tmp);
        int n = tls_->read(tmp, (size_t)want);
        if (n == kWantRead || n == kWantWrite) return n;
        if (n <= 0) return -1;
        frame_.insert(frame_.end(), tmp, tmp + n);
        need_ -= n;
      }
      frameState_ = 1;
      need_ = 2;
    }
    if (frameState_ == 1) {
      // 2B 报文长度。
      while (need_ > 0) {
        int want = need_ < (int)sizeof(tmp) ? need_ : (int)sizeof(tmp);
        int n = tls_->read(tmp, (size_t)want);
        if (n == kWantRead || n == kWantWrite) return n;
        if (n <= 0) return -1;
        frame_.insert(frame_.end(), tmp, tmp + n);
        need_ -= n;
      }
      // frame_ 布局：atyp + addr（0x01:4 / 0x04:16 / 0x03:len+name）+ 2B len。
      size_t fi = frame_[0] == 0x03 ? 3 + (size_t)frame_[1] : (frame_[0] == 0x01 ? 1 + 6 : 1 + 18);
      uint32_t len = ((uint32_t)frame_[fi] << 8) | frame_[fi + 1];
      if (len > 65507) return -1;
      frameState_ = 2;
      need_ = 2;
      payloadLen_ = len;
    }
    if (frameState_ == 2) {
      // CRLF 校验。
      while (need_ > 0) {
        int want = need_ < (int)sizeof(tmp) ? need_ : (int)sizeof(tmp);
        int n = tls_->read(tmp, (size_t)want);
        if (n == kWantRead || n == kWantWrite) return n;
        if (n <= 0) return -1;
        frame_.insert(frame_.end(), tmp, tmp + n);
        need_ -= n;
      }
      size_t fi = frame_[0] == 0x03 ? 3 + (size_t)frame_[1] : (frame_[0] == 0x01 ? 1 + 6 : 1 + 18);
      if (frame_.size() < fi + 4 || frame_[fi + 2] != '\r' || frame_[fi + 3] != '\n') {
        return -1;
      }
      if (payloadLen_ == 0) {  // 空 payload 帧
        frameState_ = -1;
        frame_.clear();
        out.clear();
        return 0;
      }
      frameState_ = 3;
      need_ = (int)payloadLen_;
      out.resize(payloadLen_);
    }
    if (frameState_ == 3) {
      // payload 本体。
      size_t off = 0;
      while (off < out.size()) {
        int n = tls_->read(out.data() + off, out.size() - off);
        if (n == kWantRead || n == kWantWrite) return n;
        if (n <= 0) return -1;
        off += (size_t)n;
      }
      frameState_ = -1;
      frame_.clear();
      return (int)off;
    }
  }
}

}  // namespace dc
