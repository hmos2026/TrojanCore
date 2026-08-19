#pragma once

#include <string>
#include <vector>

#include "stream.h"

namespace dc {

// 直连 TCP socket（用于国内分流，不经 Trojan 隧道）。
class DirectTcpStream : public ByteStream {
 public:
  ~DirectTcpStream() override;
  // 连接阶段（worker 线程）同步 connect；成功后 socket 切非阻塞，
  // 数据面由引擎 epoll 驱动。
  bool connect(const std::string& host, int port, std::string& err);
  int read(void* buf, size_t len) override;
  int write(const void* buf, size_t len) override;
  int fd() const override { return fd_; }
  bool writeAll(const void* buf, size_t len, std::string& err) override;
  void close() override;
  void closeWrite() override;
  bool valid() const { return fd_ >= 0; }
  std::string sniffedSni() override { return sni_; }

 private:
  int fd_ = -1;
  std::string sni_;      // 首个 write 里解析出的 TLS SNI（未识别为空）
  bool sniffed_ = false; // 是否已尝试过首包嗅探
};

// 直连 UDP socket（用于国内分流，不经 Trojan 隧道）。
class DirectUdpStream : public UdpStream {
 public:
  ~DirectUdpStream() override;
  bool open(const std::string& host, int port, std::string& err);
  bool writePacket(const void* payload, size_t len, std::string& err) override;
  int readPacket(std::vector<uint8_t>& out) override;
  int fd() const override { return fd_; }
  void close() override;
  bool valid() const { return fd_ >= 0; }

 private:
  int fd_ = -1;
};

}  // namespace dc
