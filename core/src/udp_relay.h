#pragma once

#include <string>
#include <vector>

#include "stream.h"

namespace dc {

// UDP 快通道：直接发往 VPS 的 UDP 8888 中继，避免 Trojan-over-TCP
// 对 QUIC/视频 UDP 的额外封装。目标地址由 App 内核提供（IP:port）。
class UdpRelayStream : public UdpStream {
 public:
  ~UdpRelayStream() override;
  bool open(const std::string& serverAddr, const std::string& token,
            uint32_t targetIp, uint16_t targetPort, std::string& err);
  bool writePacket(const void* payload, size_t len, std::string& err) override;
  int readPacket(std::vector<uint8_t>& out) override;
  int fd() const override { return fd_; }
  void close() override;

 private:
  int fd_ = -1;
  std::string token_;
  uint32_t targetIp_ = 0;
  uint16_t targetPort_ = 0;
  std::string serverHost_;
  int serverPort_ = 8888;
};

}  // namespace dc
