#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace dc {

constexpr uint8_t kProtoICMP = 1;
constexpr uint8_t kProtoTCP = 6;
constexpr uint8_t kProtoUDP = 17;
constexpr uint8_t kProtoICMP6 = 58;

// 网络序 IP 地址（v4 用前 4 字节；v6 用全部 16 字节）。
struct Addr {
  uint8_t bytes[16] = {0};
  bool v4 = true;
  bool operator==(const Addr& o) const {
    if (v4 != o.v4) return false;
    return memcmp(bytes, o.bytes, v4 ? 4 : 16) == 0;
  }
  bool operator!=(const Addr& o) const { return !(*this == o); }
};
Addr ipv4ToAddr(uint32_t ip);
// 解析 "1.2.3.4" 或 IPv6 字面量；失败返回空 Addr（v4=true, bytes 全 0）。
Addr addrFromString(const std::string& s);
std::string addrToString(const Addr& a);
// 私网/环回/未指定/组播地址（v6：::1、::、fc00::/7、fe80::/10、ff00::/8）。
bool isPrivateAddr(const Addr& a);

constexpr uint8_t kFlagFIN = 0x01;
constexpr uint8_t kFlagSYN = 0x02;
constexpr uint8_t kFlagRST = 0x04;
constexpr uint8_t kFlagPSH = 0x08;
constexpr uint8_t kFlagACK = 0x10;

struct ParsedIp {
  uint8_t proto = 0;
  Addr src;
  Addr dst;
  const uint8_t* payload = nullptr;
  size_t payloadLen = 0;
  // 分片信息（非分片包：fragOffset=0 且 moreFrags=false）
  uint32_t fragId = 0;     // 标识字段（IPv4 16 位 / IPv6 32 位）
  uint32_t fragOffset = 0; // 本片在原始载荷中的字节偏移（片偏移 × 8）
  bool moreFrags = false;  // MF 位：还有后续分片
};

struct TcpSegment {
  uint16_t sport = 0;
  uint16_t dport = 0;
  uint32_t seq = 0;
  uint32_t ack = 0;
  uint8_t flags = 0;
  uint16_t window = 0;
  const uint8_t* options = nullptr;
  size_t optionsLen = 0;
  const uint8_t* payload = nullptr;
  size_t payloadLen = 0;
};

struct UdpPacket {
  uint16_t sport = 0;
  uint16_t dport = 0;
  const uint8_t* payload = nullptr;
  size_t payloadLen = 0;
};

struct IcmpPacket {
  uint8_t type = 0;
  uint8_t code = 0;
  uint16_t id = 0;    // echo: 标识
  uint16_t seq = 0;   // echo: 序号
  const uint8_t* payload = nullptr;  // 头之后的内容
  size_t payloadLen = 0;
};

// 解析 TUN 读出的 IPv4 包；分片包也能解析（fragOffset/moreFrags 标志），
// 由调用方决定重组或丢弃。
bool parseIpv4(const uint8_t* pkt, size_t len, ParsedIp& out);
// 解析 IPv6 包：40 字节固定头 + 扩展头（hop-by-hop/路由/目的选项/分片），
// out.proto 为最终上层协议，out.payload 指向其后。
bool parseIpv6(const uint8_t* pkt, size_t len, ParsedIp& out);
bool parseTcp(const uint8_t* data, size_t len, TcpSegment& out);
bool parseUdp(const uint8_t* data, size_t len, UdpPacket& out);
// 解析 ICMP 报文（type/code/id/seq + payload）。
bool parseIcmp(const uint8_t* data, size_t len, IcmpPacket& out);

// 构建回注 TUN 的 IPv4 包。payload 为完整 L4 报文（TCP/UDP 头 + 数据）。
// fragWord 可传标志+片偏移（bit15 MF，bit14-0 片偏移×8），ident 为标识字段
// （测试构造分片包用；均为 0 表示非分片）。
std::vector<uint8_t> buildIpv4Packet(uint32_t src, uint32_t dst, uint8_t proto,
                                     const uint8_t* payload, size_t payloadLen,
                                     uint16_t fragWord = 0, uint16_t ident = 0);
// 构建 IPv6 包（40 字节固定头，无扩展头），payload 为完整 L4 报文。
std::vector<uint8_t> buildIpv6Packet(const Addr& src, const Addr& dst, uint8_t proto,
                                     const uint8_t* payload, size_t payloadLen);

// 构建 TCP 段（包含 TCP 头），options 可为空。
std::vector<uint8_t> buildTcpSegment(uint32_t srcIp, uint32_t dstIp,
                                     uint16_t sport, uint16_t dport,
                                     uint32_t seq, uint32_t ack, uint8_t flags,
                                     uint16_t window,
                                     const std::vector<uint8_t>& options,
                                     const uint8_t* payload, size_t payloadLen);
// Addr 版本：按地址族构建 v4/v6 包头 + 对应伪首部校验和。
std::vector<uint8_t> buildTcpSegment(const Addr& srcIp, const Addr& dstIp,
                                     uint16_t sport, uint16_t dport,
                                     uint32_t seq, uint32_t ack, uint8_t flags,
                                     uint16_t window,
                                     const std::vector<uint8_t>& options,
                                     const uint8_t* payload, size_t payloadLen);

// 构建 UDP 报文（包含 UDP 头），checksum 自动计算（结果 0 时置 0xffff）。
std::vector<uint8_t> buildUdpPacket(uint32_t srcIp, uint32_t dstIp,
                                    uint16_t sport, uint16_t dport,
                                    const uint8_t* payload, size_t payloadLen);
std::vector<uint8_t> buildUdpPacket(const Addr& srcIp, const Addr& dstIp,
                                    uint16_t sport, uint16_t dport,
                                    const uint8_t* payload, size_t payloadLen);

// 把收到的 ICMP echo request 段改写成 echo reply（type→0，重算校验和）。
// ICMP 校验和只覆盖报文本身（无伪首部）。
std::vector<uint8_t> buildIcmpEchoReply(const uint8_t* icmpSeg, size_t len);
// ICMPv6 echo reply（type 128→129）；ICMPv6 校验和含伪首部，需要 src/dst。
std::vector<uint8_t> buildIcmp6EchoReply(const Addr& src, const Addr& dst,
                                         const uint8_t* icmpSeg, size_t len);

std::vector<uint8_t> mssOption(uint16_t mss);

// TCP 选项解析结果（SYN 协商 + SACK 块）。
struct TcpOptions {
  uint16_t mss = 0;
  uint8_t wsShift = 0;  // 0 = 未协商窗口缩放
  bool sackPermitted = false;
  // 对端已收区间 [left, right)（SACK 块，升序）。
  struct SackBlock {
    uint32_t left = 0;
    uint32_t right = 0;
  };
  std::vector<SackBlock> sackBlocks;
};
bool parseTcpOptions(const uint8_t* opts, size_t len, TcpOptions& out);

// 构建 SYN/SYN-ACK 选项：MSS + [SACK-permitted] + [WS]，NOP 对齐 4 字节。
std::vector<uint8_t> buildSynOptions(uint16_t mss, uint8_t wsShift, bool sack);
// 构建 ACK 的 SACK 块选项（最多 4 块）；无块时返回空。
std::vector<uint8_t> buildSackOption(const std::vector<TcpOptions::SackBlock>& blocks);

// 工具：RFC 1071 校验和（对任意字节流）。
uint16_t rfc1071Checksum(const uint8_t* data, size_t len);

}  // namespace dc
