#include "packet.h"

#include <arpa/inet.h>
#include <string.h>

#include <cstring>

#include "common.h"

namespace dc {

Addr ipv4ToAddr(uint32_t ip) {
  Addr a;
  memcpy(a.bytes, &ip, 4);
  a.v4 = true;
  return a;
}

Addr addrFromString(const std::string& s) {
  Addr a;
  if (inet_pton(AF_INET, s.c_str(), a.bytes) == 1) {
    a.v4 = true;
    return a;
  }
  if (inet_pton(AF_INET6, s.c_str(), a.bytes) == 1) {
    a.v4 = false;
    return a;
  }
  return Addr();
}

std::string addrToString(const Addr& a) {
  char buf[INET6_ADDRSTRLEN] = {0};
  if (a.v4) {
    inet_ntop(AF_INET, a.bytes, buf, sizeof(buf));
  } else {
    inet_ntop(AF_INET6, a.bytes, buf, sizeof(buf));
  }
  return std::string(buf);
}

bool isPrivateAddr(const Addr& a) {
  if (a.v4) {
    return isPrivateIpv4(*reinterpret_cast<const uint32_t*>(a.bytes));
  }
  const uint8_t* b = a.bytes;
  // ::1 环回 / :: 未指定 / fc00::/7 ULA / fe80::/10 链路本地 / ff00::/8 组播
  bool zeroPrefix = true;
  for (int i = 0; i < 10; i++) {
    if (b[i] != 0) {
      zeroPrefix = false;
      break;
    }
  }
  if (zeroPrefix && b[10] == 0xff && b[11] == 0xff) return true;  // ::1/::/::ffff
  if ((b[0] & 0xfe) == 0xfc) return true;  // fc00::/7
  if ((b[0] & 0xff) == 0xfe && (b[1] & 0xc0) == 0x80) return true;  // fe80::/10
  if ((b[0] & 0xff) == 0xff) return true;  // ff00::/8
  return false;
}

static uint16_t foldChecksum(uint32_t sum) {
  while (sum >> 16) {
    sum = (sum & 0xffff) + (sum >> 16);
  }
  return (uint16_t)(~sum);
}

uint16_t rfc1071Checksum(const uint8_t* data, size_t len) {
  uint32_t sum = 0;
  size_t i = 0;
  while (i + 1 < len) {
    uint16_t word = ((uint16_t)data[i] << 8) | data[i + 1];
    sum += word;
    i += 2;
  }
  if (i < len) {
    sum += ((uint16_t)data[i] << 8);
  }
  return foldChecksum(sum);
}

static uint16_t ipHeaderChecksum(const uint8_t* hdr, size_t len) {
  return rfc1071Checksum(hdr, len);
}

static uint32_t sumBigEndianWords(const uint8_t* data, size_t len) {
  uint32_t sum = 0;
  size_t i = 0;
  while (i + 1 < len) {
    sum += ((uint16_t)data[i] << 8) | data[i + 1];
    i += 2;
  }
  if (i < len) {
    sum += ((uint16_t)data[i] << 8);
  }
  return sum;
}

// IPv6 伪首部校验和：40 字节伪首部（src16 + dst16 + 32 位长度 + 3 字节零 + next）。
static uint16_t transportChecksum6(const Addr& src, const Addr& dst, uint8_t proto,
                                   const uint8_t* segment, size_t len) {
  uint8_t pseudo[40] = {0};
  memcpy(pseudo, src.bytes, 16);
  memcpy(pseudo + 16, dst.bytes, 16);
  pseudo[32] = (uint8_t)((len >> 24) & 0xff);
  pseudo[33] = (uint8_t)((len >> 16) & 0xff);
  pseudo[34] = (uint8_t)((len >> 8) & 0xff);
  pseudo[35] = (uint8_t)(len & 0xff);
  pseudo[39] = proto;
  uint32_t sum = sumBigEndianWords(pseudo, sizeof(pseudo));
  sum += sumBigEndianWords(segment, len);
  return foldChecksum(sum);
}

static uint16_t transportChecksum(uint32_t src, uint32_t dst, uint8_t proto,
                                  const uint8_t* segment, size_t len) {
  // 伪首部必须按网络字节序的 16 位字求和；直接把 IP 地址的内存字节
  // 拷贝出来即可（解析时原样保存了网络序字节）。
  uint8_t pseudo[12] = {0};
  memcpy(pseudo, &src, 4);
  memcpy(pseudo + 4, &dst, 4);
  pseudo[9] = proto;
  pseudo[10] = (uint8_t)((len >> 8) & 0xff);
  pseudo[11] = (uint8_t)(len & 0xff);
  uint32_t sum = sumBigEndianWords(pseudo, sizeof(pseudo));
  sum += sumBigEndianWords(segment, len);
  return foldChecksum(sum);
}

bool parseIpv4(const uint8_t* pkt, size_t len, ParsedIp& out) {
  if (pkt == nullptr || len < 20) return false;
  uint8_t vihl = pkt[0];
  if ((vihl >> 4) != 4) return false;
  size_t ihl = (size_t)(vihl & 0x0f) * 4;
  if (ihl < 20 || ihl > len) return false;

  uint16_t totalLen = ((uint16_t)pkt[2] << 8) | pkt[3];
  if (totalLen < ihl || totalLen > len) return false;

  uint16_t frag = ((uint16_t)pkt[6] << 8) | pkt[7];
  out.fragOffset = (uint16_t)((frag & 0x1fff) * 8);
  out.moreFrags = (frag & 0x2000) != 0;
  out.fragId = (uint16_t)(((uint16_t)pkt[4] << 8) | pkt[5]);

  out.proto = pkt[9];
  memcpy(&out.src, pkt + 12, 4);
  memcpy(&out.dst, pkt + 16, 4);
  out.payload = pkt + ihl;
  out.payloadLen = totalLen - ihl;
  return true;
}

bool parseIpv6(const uint8_t* pkt, size_t len, ParsedIp& out) {
  if (pkt == nullptr || len < 40) return false;
  if ((pkt[0] >> 4) != 6) return false;
  uint32_t payloadLen = ((uint32_t)pkt[4] << 8) | pkt[5];
  if (payloadLen == 0) return false;  // jumbogram 不支持
  if (40 + payloadLen > len) return false;

  out.src.v4 = false;
  out.dst.v4 = false;
  memcpy(out.src.bytes, pkt + 8, 16);
  memcpy(out.dst.bytes, pkt + 24, 16);
  out.fragId = 0;
  out.fragOffset = 0;
  out.moreFrags = false;

  size_t off = 40;
  size_t end = 40 + payloadLen;
  uint8_t next = pkt[6];
  while (true) {
    if (next == kProtoTCP || next == kProtoUDP || next == kProtoICMP6) {
      out.proto = next;
      out.payload = pkt + off;
      out.payloadLen = end - off;
      return true;
    }
    // 扩展头：hop-by-hop(0) / 路由(43) / 目的选项(60)：TLV 型。
    if (next == 0 || next == 43 || next == 60) {
      if (off + 8 > end) return false;
      size_t hdrLen = 8 + (size_t)pkt[off + 1] * 8;
      if (off + hdrLen > end) return false;
      next = pkt[off];
      off += hdrLen;
      continue;
    }
    // 分片头(44)：固定 8 字节。
    if (next == 44) {
      if (off + 8 > end) return false;
      uint32_t fragWord = ((uint32_t)pkt[off + 2] << 8) | pkt[off + 3];
      out.fragId = ((uint32_t)pkt[off + 4] << 24) | ((uint32_t)pkt[off + 5] << 16) |
                   ((uint32_t)pkt[off + 6] << 8) | pkt[off + 7];
      out.fragOffset = (fragWord & 0xfff8);  // 13 位偏移字段 × 8 = 字节偏移
      out.moreFrags = (fragWord & 0x0001) != 0;
      next = pkt[off];
      off += 8;
      continue;
    }
    // 其它扩展头（认证头等）：不支持，丢弃。
    return false;
  }
}

bool parseTcp(const uint8_t* data, size_t len, TcpSegment& out) {
  if (data == nullptr || len < 20) return false;
  out.sport = ((uint16_t)data[0] << 8) | data[1];
  out.dport = ((uint16_t)data[2] << 8) | data[3];
  memcpy(&out.seq, data + 4, 4);
  memcpy(&out.ack, data + 8, 4);
  out.seq = ntohl(out.seq);
  out.ack = ntohl(out.ack);
  size_t off = (size_t)(data[12] >> 4) * 4;
  out.flags = data[13];
  out.window = ((uint16_t)data[14] << 8) | data[15];
  if (off < 20 || off > len) return false;
  out.options = data + 20;
  out.optionsLen = off - 20;
  out.payload = data + off;
  out.payloadLen = len - off;
  return true;
}

bool parseUdp(const uint8_t* data, size_t len, UdpPacket& out) {
  if (data == nullptr || len < 8) return false;
  out.sport = ((uint16_t)data[0] << 8) | data[1];
  out.dport = ((uint16_t)data[2] << 8) | data[3];
  uint16_t udpLen = ((uint16_t)data[4] << 8) | data[5];
  if (udpLen < 8 || udpLen > len) return false;
  out.payload = data + 8;
  out.payloadLen = udpLen - 8;
  return true;
}

std::vector<uint8_t> buildIpv4Packet(uint32_t src, uint32_t dst, uint8_t proto,
                                     const uint8_t* payload, size_t payloadLen,
                                     uint16_t fragWord, uint16_t ident) {
  if (payloadLen > 65515) return {};
  size_t total = 20 + payloadLen;
  std::vector<uint8_t> pkt(total, 0);
  pkt[0] = 0x45;  // IPv4, IHL=20
  pkt[1] = 0;     // DSCP/ECN
  pkt[2] = (uint8_t)(total >> 8);
  pkt[3] = (uint8_t)(total & 0xff);
  pkt[4] = (uint8_t)(ident >> 8);
  pkt[5] = (uint8_t)(ident & 0xff);
  pkt[6] = (uint8_t)(fragWord >> 8);
  pkt[7] = (uint8_t)(fragWord & 0xff);
  pkt[8] = 64;  // TTL
  pkt[9] = proto;
  pkt[10] = 0;  // checksum
  pkt[11] = 0;
  memcpy(pkt.data() + 12, &src, 4);
  memcpy(pkt.data() + 16, &dst, 4);
  uint16_t cs = ipHeaderChecksum(pkt.data(), 20);
  pkt[10] = (uint8_t)(cs >> 8);
  pkt[11] = (uint8_t)(cs & 0xff);
  memcpy(pkt.data() + 20, payload, payloadLen);
  return pkt;
}

std::vector<uint8_t> buildIpv6Packet(const Addr& src, const Addr& dst, uint8_t proto,
                                     const uint8_t* payload, size_t payloadLen) {
  if (src.v4 || dst.v4 || payloadLen > 65535) return {};
  size_t total = 40 + payloadLen;
  std::vector<uint8_t> pkt(total, 0);
  pkt[0] = 0x60;  // version 6
  pkt[4] = (uint8_t)(payloadLen >> 8);
  pkt[5] = (uint8_t)(payloadLen & 0xff);
  pkt[6] = proto;  // next header（无扩展头）
  pkt[7] = 64;     // hop limit
  memcpy(pkt.data() + 8, src.bytes, 16);
  memcpy(pkt.data() + 24, dst.bytes, 16);
  if (payload != nullptr && payloadLen > 0) {
    memcpy(pkt.data() + 40, payload, payloadLen);
  }
  return pkt;
}

// Addr 版构建 TCP 段：按地址族选择伪首部校验和。
std::vector<uint8_t> buildTcpSegment(const Addr& srcIp, const Addr& dstIp,
                                     uint16_t sport, uint16_t dport,
                                     uint32_t seq, uint32_t ack, uint8_t flags,
                                     uint16_t window,
                                     const std::vector<uint8_t>& options,
                                     const uint8_t* payload, size_t payloadLen) {
  auto seg = buildTcpSegment(0, 0, sport, dport, seq, ack, flags, window, options,
                             payload, payloadLen);
  seg[16] = 0;  // 先清零：内层构建(0.0.0.0)已写入旧校验和，必须清掉再算
  seg[17] = 0;
  uint16_t cs;
  if (!srcIp.v4 && !dstIp.v4) {
    cs = transportChecksum6(srcIp, dstIp, kProtoTCP, seg.data(), seg.size());
  } else {
    uint32_t s = 0, d = 0;
    memcpy(&s, srcIp.bytes, 4);
    memcpy(&d, dstIp.bytes, 4);
    cs = transportChecksum(s, d, kProtoTCP, seg.data(), seg.size());
  }
  if (cs == 0) cs = 0xffff;
  seg[16] = (uint8_t)(cs >> 8);
  seg[17] = (uint8_t)(cs & 0xff);
  return seg;
}

std::vector<uint8_t> buildUdpPacket(const Addr& srcIp, const Addr& dstIp,
                                    uint16_t sport, uint16_t dport,
                                    const uint8_t* payload, size_t payloadLen) {
  auto udp = buildUdpPacket(0, 0, sport, dport, payload, payloadLen);
  udp[6] = 0;  // 清零旧校验和再重算
  udp[7] = 0;
  uint16_t cs;
  if (!srcIp.v4 && !dstIp.v4) {
    cs = transportChecksum6(srcIp, dstIp, kProtoUDP, udp.data(), udp.size());
  } else {
    uint32_t s = 0, d = 0;
    memcpy(&s, srcIp.bytes, 4);
    memcpy(&d, dstIp.bytes, 4);
    cs = transportChecksum(s, d, kProtoUDP, udp.data(), udp.size());
  }
  if (cs == 0) cs = 0xffff;
  udp[6] = (uint8_t)(cs >> 8);
  udp[7] = (uint8_t)(cs & 0xff);
  return udp;
}

std::vector<uint8_t> buildTcpSegment(uint32_t srcIp, uint32_t dstIp,
                                     uint16_t sport, uint16_t dport,
                                     uint32_t seq, uint32_t ack, uint8_t flags,
                                     uint16_t window,
                                     const std::vector<uint8_t>& options,
                                     const uint8_t* payload, size_t payloadLen) {
  size_t headerLen = 20 + options.size();
  std::vector<uint8_t> seg(headerLen + payloadLen, 0);
  uint16_t sp = htons(sport);
  uint16_t dp = htons(dport);
  uint32_t seqN = htonl(seq);
  uint32_t ackN = htonl(ack);
  memcpy(seg.data(), &sp, 2);
  memcpy(seg.data() + 2, &dp, 2);
  memcpy(seg.data() + 4, &seqN, 4);
  memcpy(seg.data() + 8, &ackN, 4);
  seg[12] = (uint8_t)((headerLen / 4) << 4);
  seg[13] = flags;
  uint16_t win = htons(window);
  memcpy(seg.data() + 14, &win, 2);
  seg[16] = 0;  // checksum
  seg[17] = 0;
  seg[18] = 0;  // urgent
  seg[19] = 0;
  if (!options.empty()) {
    memcpy(seg.data() + 20, options.data(), options.size());
  }
  if (payload != nullptr && payloadLen > 0) {
    memcpy(seg.data() + headerLen, payload, payloadLen);
  }
  uint16_t cs = transportChecksum(srcIp, dstIp, kProtoTCP, seg.data(), seg.size());
  if (cs == 0) cs = 0xffff;
  seg[16] = (uint8_t)(cs >> 8);
  seg[17] = (uint8_t)(cs & 0xff);
  return seg;
}

bool parseIcmp(const uint8_t* data, size_t len, IcmpPacket& out) {
  if (data == nullptr || len < 8) return false;
  out.type = data[0];
  out.code = data[1];
  out.id = (uint16_t)(((uint16_t)data[4] << 8) | data[5]);
  out.seq = (uint16_t)(((uint16_t)data[6] << 8) | data[7]);
  out.payload = data + 8;
  out.payloadLen = len - 8;
  return true;
}

std::vector<uint8_t> buildIcmpEchoReply(const uint8_t* icmpSeg, size_t len) {
  if (icmpSeg == nullptr || len < 8) return {};
  std::vector<uint8_t> out(icmpSeg, icmpSeg + len);
  out[0] = 0;  // type: echo reply
  out[1] = 0;  // code
  out[2] = 0;  // checksum 重算
  out[3] = 0;
  uint16_t cs = rfc1071Checksum(out.data(), out.size());
  if (cs == 0) cs = 0xffff;
  out[2] = (uint8_t)(cs >> 8);
  out[3] = (uint8_t)(cs & 0xff);
  return out;
}

std::vector<uint8_t> buildIcmp6EchoReply(const Addr& src, const Addr& dst,
                                         const uint8_t* icmpSeg, size_t len) {
  if (icmpSeg == nullptr || len < 8) return {};
  std::vector<uint8_t> out(icmpSeg, icmpSeg + len);
  out[0] = 129;  // type: ICMPv6 echo reply
  out[1] = 0;
  out[2] = 0;
  out[3] = 0;
  // ICMPv6 校验和覆盖伪首部（src16 + dst16 + len + next=58）。
  uint8_t pseudo[40] = {0};
  memcpy(pseudo, src.bytes, 16);
  memcpy(pseudo + 16, dst.bytes, 16);
  pseudo[32] = (uint8_t)((len >> 24) & 0xff);
  pseudo[33] = (uint8_t)((len >> 16) & 0xff);
  pseudo[34] = (uint8_t)((len >> 8) & 0xff);
  pseudo[35] = (uint8_t)(len & 0xff);
  pseudo[39] = kProtoICMP6;
  uint32_t sum = sumBigEndianWords(pseudo, sizeof(pseudo));
  sum += sumBigEndianWords(out.data(), out.size());
  uint16_t cs = foldChecksum(sum);
  if (cs == 0) cs = 0xffff;
  out[2] = (uint8_t)(cs >> 8);
  out[3] = (uint8_t)(cs & 0xff);
  return out;
}

std::vector<uint8_t> buildUdpPacket(uint32_t srcIp, uint32_t dstIp,
                                    uint16_t sport, uint16_t dport,
                                    const uint8_t* payload, size_t payloadLen) {
  if (payloadLen > 65507) return {};
  std::vector<uint8_t> udp(8 + payloadLen, 0);
  uint16_t sp = htons(sport);
  uint16_t dp = htons(dport);
  uint16_t len = htons((uint16_t)(8 + payloadLen));
  memcpy(udp.data(), &sp, 2);
  memcpy(udp.data() + 2, &dp, 2);
  memcpy(udp.data() + 4, &len, 2);
  if (payload != nullptr && payloadLen > 0) {
    memcpy(udp.data() + 8, payload, payloadLen);
  }
  uint16_t cs = transportChecksum(srcIp, dstIp, kProtoUDP, udp.data(), udp.size());
  if (cs == 0) cs = 0xffff;
  udp[6] = (uint8_t)(cs >> 8);
  udp[7] = (uint8_t)(cs & 0xff);
  return udp;
}

std::vector<uint8_t> mssOption(uint16_t mss) {
  return {2, 4, (uint8_t)(mss >> 8), (uint8_t)(mss & 0xff)};
}

bool parseTcpOptions(const uint8_t* opts, size_t len, TcpOptions& out) {
  if (opts == nullptr || len == 0) return true;
  size_t i = 0;
  while (i < len) {
    uint8_t kind = opts[i];
    if (kind == 0) break;  // EOL
    if (kind == 1) {       // NOP
      i++;
      continue;
    }
    if (i + 1 >= len || opts[i + 1] < 2) break;
    size_t optLen = opts[i + 1];
    if (i + optLen > len) break;
    switch (kind) {
      case 2:  // MSS
        if (optLen >= 4) out.mss = (uint16_t)((opts[i + 2] << 8) | opts[i + 3]);
        break;
      case 3:  // 窗口缩放
        if (optLen >= 3) out.wsShift = opts[i + 2];
        break;
      case 4:  // SACK-permitted
        out.sackPermitted = true;
        break;
      case 5: {  // SACK 块
        size_t n = (optLen - 2) / 8;
        for (size_t b = 0; b < n && b < 4; b++) {
          TcpOptions::SackBlock blk;
          blk.left = ((uint32_t)opts[i + 2 + b * 8] << 24) |
                     ((uint32_t)opts[i + 3 + b * 8] << 16) |
                     ((uint32_t)opts[i + 4 + b * 8] << 8) | opts[i + 5 + b * 8];
          blk.right = ((uint32_t)opts[i + 6 + b * 8] << 24) |
                      ((uint32_t)opts[i + 7 + b * 8] << 16) |
                      ((uint32_t)opts[i + 8 + b * 8] << 8) | opts[i + 9 + b * 8];
          if (blk.right > blk.left) out.sackBlocks.push_back(blk);
        }
        break;
      }
      default:
        break;
    }
    i += optLen;
  }
  return true;
}

std::vector<uint8_t> buildSynOptions(uint16_t mss, uint8_t wsShift, bool sack) {
  std::vector<uint8_t> opts;
  opts.push_back(2);
  opts.push_back(4);
  opts.push_back((uint8_t)(mss >> 8));
  opts.push_back((uint8_t)(mss & 0xff));
  if (sack) {
    opts.push_back(4);  // SACK-permitted
    opts.push_back(2);
  }
  if (wsShift > 0) {
    opts.push_back(3);
    opts.push_back(3);
    opts.push_back(wsShift);
  }
  while (opts.size() % 4 != 0) opts.push_back(1);  // NOP 对齐
  return opts;
}

std::vector<uint8_t> buildSackOption(const std::vector<TcpOptions::SackBlock>& blocks) {
  size_t n = blocks.size() < 4 ? blocks.size() : 4;
  if (n == 0) return {};
  std::vector<uint8_t> opts;
  opts.push_back(5);
  opts.push_back((uint8_t)(2 + n * 8));
  for (size_t b = 0; b < n; b++) {
    for (int shift = 24; shift >= 0; shift -= 8) {
      opts.push_back((uint8_t)(blocks[b].left >> shift));
    }
    for (int shift = 24; shift >= 0; shift -= 8) {
      opts.push_back((uint8_t)(blocks[b].right >> shift));
    }
  }
  while (opts.size() % 4 != 0) opts.push_back(1);  // NOP 对齐 4 字节
  return opts;
}

}  // namespace dc
