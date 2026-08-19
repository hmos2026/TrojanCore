#pragma once

#include <atomic>
#include <cstdint>
#include <functional>
#include <string>

#include "packet.h"

namespace dc {

using LogFn = std::function<void(const std::string&)>;

struct Config {
  // serverAddr: host:port，例如 YOUR_SERVER_IP:9443
  std::string serverAddr;
  std::string password;
  std::string certPem;  // 服务器证书 PEM，用于 SHA-256 pin
  int mtu = 1400;
  bool split = false;  // true：国内 IP 直连；false：全量走 Trojan
  // kill switch：服务器不可用时，本应走隧道的流量直接丢弃
  // （不放行直连，防止流量裸奔）；直连流量不受影响。
  bool killSwitch = true;
  bool udpRelayEnabled = false;
  std::string udpRelayAddr;
  std::string udpRelayToken;
};

struct Status {
  bool running = false;
  std::string err;
  int64_t tcpActive = 0;
  int64_t udpActive = 0;
  uint64_t bytesUp = 0;    // 客户端 -> 外网
  uint64_t bytesDown = 0;  // 外网 -> 客户端
  uint64_t packetsIn = 0;
  uint64_t packetsDropped = 0;
  int64_t uptimeMs = 0;
  // 分流开关（诊断用）：true=仅 PAC 走代理，false=全局代理。
  bool split = true;
};

inline std::string ipv4ToString(uint32_t ip) {
  char buf[16] = {0};
  snprintf(buf, sizeof(buf), "%u.%u.%u.%u",
           (unsigned)(ip & 0xff), (unsigned)((ip >> 8) & 0xff),
           (unsigned)((ip >> 16) & 0xff), (unsigned)((ip >> 24) & 0xff));
  return std::string(buf);
}

inline uint32_t ipv4FromString(const std::string& s) {
  unsigned a = 0, b = 0, c = 0, d = 0;
  if (sscanf(s.c_str(), "%u.%u.%u.%u", &a, &b, &c, &d) == 4) {
    if (a <= 255 && b <= 255 && c <= 255 && d <= 255) {
      return a | (b << 8) | (c << 16) | (d << 24);
    }
  }
  return 0;
}

inline bool isPrivateIpv4(uint32_t ip) {
  unsigned a = (unsigned)(ip & 0xff);
  unsigned b = (unsigned)((ip >> 8) & 0xff);
  if (a == 10 || a == 127) return true;
  if (a == 169 && b == 254) return true;
  if (a == 172 && b >= 16 && b <= 31) return true;
  if (a == 192 && b == 168) return true;
  if (a == 0 || a >= 224) return true;
  return false;
}

inline std::string tcpKey(uint32_t srcIp, uint16_t srcPort, uint32_t dstIp, uint16_t dstPort) {
  char buf[96] = {0};
  snprintf(buf, sizeof(buf), "%u.%u.%u.%u:%u-%u.%u.%u.%u:%u",
           (unsigned)(srcIp & 0xff), (unsigned)((srcIp >> 8) & 0xff),
           (unsigned)((srcIp >> 16) & 0xff), (unsigned)((srcIp >> 24) & 0xff),
           (unsigned)srcPort,
           (unsigned)(dstIp & 0xff), (unsigned)((dstIp >> 8) & 0xff),
           (unsigned)((dstIp >> 16) & 0xff), (unsigned)((dstIp >> 24) & 0xff),
           (unsigned)dstPort);
  return std::string(buf);
}

inline std::string udpKey(uint32_t srcIp, uint16_t srcPort) {
  return tcpKey(srcIp, srcPort, 0, 0);
}

// Addr 版本（IPv4/IPv6 双栈流键）。
inline std::string tcpKey(const Addr& srcIp, uint16_t srcPort, const Addr& dstIp,
                          uint16_t dstPort) {
  return addrToString(srcIp) + ":" + std::to_string(srcPort) + "-" +
         addrToString(dstIp) + ":" + std::to_string(dstPort);
}

inline std::string udpKey(const Addr& srcIp, uint16_t srcPort) {
  return tcpKey(srcIp, srcPort, Addr(), 0);
}

}  // namespace dc
