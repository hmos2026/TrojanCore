#include <arpa/inet.h>
#include <assert.h>
#include <chrono>
#include <stdio.h>
#include <string.h>

#include <vector>

#include "../src/common.h"
#include "../src/fragment.h"
#include "../src/packet.h"

static int64_t nowMs() {
  return std::chrono::duration_cast<std::chrono::milliseconds>(
             std::chrono::steady_clock::now().time_since_epoch())
      .count();
}

using namespace dc;

static int failures = 0;

#define CHECK(cond)                                                    \
  do {                                                                 \
    if (!(cond)) {                                                     \
      printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);           \
      failures++;                                                      \
    }                                                                  \
  } while (0)

static uint16_t csumOver(const uint8_t* data, size_t len) {
  return rfc1071Checksum(data, len);
}

// 用“伪首部 + TCP/UDP 段”的完整字节重新计算校验和，结果必须为 0。
static void verifyTransportChecksum(uint32_t src, uint32_t dst, uint8_t proto,
                                    const std::vector<uint8_t>& seg) {
  uint8_t pseudo[12] = {0};
  memcpy(pseudo, &src, 4);
  memcpy(pseudo + 4, &dst, 4);
  pseudo[9] = proto;
  pseudo[10] = (uint8_t)((seg.size() >> 8) & 0xff);
  pseudo[11] = (uint8_t)(seg.size() & 0xff);
  std::vector<uint8_t> all(pseudo, pseudo + 12);
  all.insert(all.end(), seg.begin(), seg.end());
  CHECK(csumOver(all.data(), all.size()) == 0);
}

static void testIpBuildParse() {
  uint8_t payload[] = {1, 2, 3, 4};
  uint32_t src = ipv4FromString("10.89.0.2");
  uint32_t dst = ipv4FromString("8.8.8.8");
  auto pkt = buildIpv4Packet(src, dst, kProtoUDP, payload, sizeof(payload));
  ParsedIp ip;
  CHECK(parseIpv4(pkt.data(), pkt.size(), ip));
  CHECK(ip.src == ipv4ToAddr(src));
  CHECK(ip.dst == ipv4ToAddr(dst));
  CHECK(ip.proto == kProtoUDP);
  CHECK(ip.payloadLen == sizeof(payload));
  // IP 头完整字节校验和结果应为 0。
  CHECK(csumOver(pkt.data(), 20) == 0);
}

static void testTcpChecksumRoundtrip() {
  uint32_t src = ipv4FromString("10.0.0.1");
  uint32_t dst = ipv4FromString("10.0.0.2");
  auto seg = buildTcpSegment(src, dst, 1234, 80, 100, 200,
                             kFlagSYN | kFlagACK, 65535,
                             mssOption(1360), (const uint8_t*)"hi", 2);
  verifyTransportChecksum(src, dst, kProtoTCP, seg);

  TcpSegment out;
  CHECK(parseTcp(seg.data(), seg.size(), out));
  CHECK(out.sport == 1234);
  CHECK(out.dport == 80);
  CHECK(out.seq == 100);
  CHECK(out.ack == 200);
  CHECK(out.flags == (kFlagSYN | kFlagACK));
  CHECK(out.optionsLen == 4);
  CHECK(out.payloadLen == 2);
  CHECK(memcmp(out.payload, "hi", 2) == 0);
}

static void testUdpRoundtrip() {
  uint32_t src = ipv4FromString("1.1.1.1");
  uint32_t dst = ipv4FromString("10.0.0.2");
  const char* data = "dns-payload";
  auto udp = buildUdpPacket(src, dst, 53, 40000, (const uint8_t*)data, strlen(data));
  verifyTransportChecksum(src, dst, kProtoUDP, udp);

  UdpPacket out;
  CHECK(parseUdp(udp.data(), udp.size(), out));
  CHECK(out.sport == 53);
  CHECK(out.dport == 40000);
  CHECK(out.payloadLen == strlen(data));
}

static void testIcmpRoundtrip() {
  std::vector<uint8_t> echo(8 + 4);
  echo[0] = 8;  // echo request
  echo[1] = 0;
  echo[4] = 0x12; echo[5] = 0x34;  // id
  echo[6] = 0; echo[7] = 5;        // seq
  memcpy(echo.data() + 8, "data", 4);
  uint16_t cs = rfc1071Checksum(echo.data(), echo.size());
  echo[2] = (uint8_t)(cs >> 8);
  echo[3] = (uint8_t)(cs & 0xff);
  CHECK(rfc1071Checksum(echo.data(), echo.size()) == 0);

  IcmpPacket out;
  CHECK(parseIcmp(echo.data(), echo.size(), out));
  CHECK(out.type == 8 && out.id == 0x1234 && out.seq == 5 && out.payloadLen == 4);

  auto reply = buildIcmpEchoReply(echo.data(), echo.size());
  CHECK(reply.size() == echo.size());
  CHECK(reply[0] == 0);  // echo reply
  CHECK(rfc1071Checksum(reply.data(), reply.size()) == 0);
  IcmpPacket rp;
  CHECK(parseIcmp(reply.data(), reply.size(), rp));
  CHECK(rp.type == 0 && rp.id == 0x1234 && rp.seq == 5);
}

static void testFragmentParse() {
  // id=0x1234, MF=1, 片偏移字段 100 → 字节偏移 800
  uint8_t pkt[20] = {0x45, 0, 0, 20, 0x12, 0x34, 0x20, 0x64, 64, 17, 0, 0, 1, 1, 1, 1, 8, 8, 8, 8};
  ParsedIp ip;
  CHECK(parseIpv4(pkt, sizeof(pkt), ip));
  CHECK(ip.fragId == 0x1234);
  CHECK(ip.moreFrags);
  CHECK(ip.fragOffset == 800);
  CHECK(ip.proto == kProtoUDP);
}

// 构造一个分片 IP 包并解析出 ParsedIp + 载荷。
static void makeFrag(uint32_t src, uint32_t dst, uint16_t id, uint16_t offset,
                     bool more, const std::vector<uint8_t>& payload,
                     std::vector<uint8_t>& pkt, ParsedIp& ip) {
  uint16_t fragWord = (uint16_t)((more ? 0x2000 : 0) | (offset / 8));
  pkt = buildIpv4Packet(src, dst, kProtoUDP, payload.data(), payload.size(),
                        fragWord, id);
  CHECK(parseIpv4(pkt.data(), pkt.size(), ip));
  CHECK(ip.fragId == id);
  CHECK(ip.fragOffset == offset);
  CHECK(ip.moreFrags == more);
}

static void testReassembleBasic() {
  FragmentReassembler r;
  uint32_t src = ipv4FromString("1.1.1.1");
  uint32_t dst = ipv4FromString("10.0.0.2");
  int64_t t = nowMs();
  std::vector<uint8_t> full;
  // 乱序：先尾片（offset 700, MF=0），再首片（offset 0, MF=1）
  std::vector<uint8_t> tail(400, 0xcc);
  std::vector<uint8_t> head(704, 0xaa);
  std::vector<uint8_t> pkt;
  ParsedIp ip;
  makeFrag(src, dst, 7, 704, false, tail, pkt, ip);
  CHECK(!r.feed(ip, ip.payload, ip.payloadLen, full, t));
  makeFrag(src, dst, 7, 0, true, head, pkt, ip);
  CHECK(r.feed(ip, ip.payload, ip.payloadLen, full, t));
  CHECK(full.size() == 1104);
  CHECK(full[0] == 0xaa && full[699] == 0xaa);
  CHECK(full[704] == 0xcc && full[1103] == 0xcc);
}

static void testReassembleDuplicateOverlap() {
  FragmentReassembler r;
  uint32_t src = ipv4FromString("1.1.1.1");
  uint32_t dst = ipv4FromString("10.0.0.2");
  int64_t t = nowMs();
  std::vector<uint8_t> full;
  std::vector<uint8_t> pkt;
  ParsedIp ip;
  // 首片 0..500
  std::vector<uint8_t> a(512, 0x11);
  makeFrag(src, dst, 9, 0, true, a, pkt, ip);
  CHECK(!r.feed(ip, ip.payload, ip.payloadLen, full, t));
  // 重复首片（内容不同也应被丢弃）
  std::vector<uint8_t> a2(512, 0xff);
  makeFrag(src, dst, 9, 0, true, a2, pkt, ip);
  CHECK(!r.feed(ip, ip.payload, ip.payloadLen, full, t));
  // 重叠尾片：300..900（覆盖 300..500，与尾片重叠 700..900）
  std::vector<uint8_t> mid(600, 0x22);
  makeFrag(src, dst, 9, 320, true, mid, pkt, ip);
  CHECK(!r.feed(ip, ip.payload, ip.payloadLen, full, t));
  // 尾片 700..1100
  std::vector<uint8_t> c(400, 0x33);
  makeFrag(src, dst, 9, 704, false, c, pkt, ip);
  CHECK(r.feed(ip, ip.payload, ip.payloadLen, full, t));
  CHECK(full.size() == 1104);
  // 已存数据优先：0..512 = 0x11（首片保留，mid 头部 320..512 被覆盖丢弃），
  // 512..920 = 0x22（mid 保留），920..1104 = 0x33（尾片保留）
  CHECK(full[299] == 0x11);
  CHECK(full[319] == 0x11);
  CHECK(full[511] == 0x11);
  CHECK(full[512] == 0x22);
  CHECK(full[919] == 0x22);
  CHECK(full[920] == 0x33);
  CHECK(full[1103] == 0x33);
}

static void testReassembleReap() {
  FragmentReassembler r;
  uint32_t src = ipv4FromString("1.1.1.1");
  uint32_t dst = ipv4FromString("10.0.0.2");
  int64_t t = nowMs();
  std::vector<uint8_t> full;
  // 只有尾片，无首片：永不完成，超时后回收。
  std::vector<uint8_t> tail(400, 0xcc);
  std::vector<uint8_t> pkt;
  ParsedIp ip;
  makeFrag(src, dst, 11, 704, false, tail, pkt, ip);
  CHECK(!r.feed(ip, ip.payload, ip.payloadLen, full, t));
  r.reap(t + 29999);
  // 未超时：再喂首片仍应完成
  std::vector<uint8_t> head(704, 0xaa);
  makeFrag(src, dst, 11, 0, true, head, pkt, ip);
  CHECK(r.feed(ip, ip.payload, ip.payloadLen, full, t + 29999));
  CHECK(full.size() == 1104);
  // 另一个会话，只喂尾片，超时后回收 → 再喂首片不再完成
  makeFrag(src, dst, 12, 704, false, tail, pkt, ip);
  CHECK(!r.feed(ip, ip.payload, ip.payloadLen, full, t));
  r.reap(t + 30001);
  makeFrag(src, dst, 12, 0, true, head, pkt, ip);
  CHECK(!r.feed(ip, ip.payload, ip.payloadLen, full, t + 30001));
  // 会话上限淘汰：塞满 64 个不完整会话，最老的被挤掉
  for (int i = 0; i < 100; i++) {
    std::vector<uint8_t> small(8, (uint8_t)i);
    makeFrag(src, dst, (uint16_t)(1000 + i), 96, false, small, pkt, ip);
    CHECK(!r.feed(ip, ip.payload, ip.payloadLen, full, t + i));
  }
}

// IPv6 伪首部（40 字节）校验：完整字节重新计算必须为 0。
static void verifyTransportChecksum6(const Addr& src, const Addr& dst, uint8_t proto,
                                     const std::vector<uint8_t>& seg) {
  uint8_t pseudo[40] = {0};
  memcpy(pseudo, src.bytes, 16);
  memcpy(pseudo + 16, dst.bytes, 16);
  pseudo[32] = (uint8_t)((seg.size() >> 24) & 0xff);
  pseudo[33] = (uint8_t)((seg.size() >> 16) & 0xff);
  pseudo[34] = (uint8_t)((seg.size() >> 8) & 0xff);
  pseudo[35] = (uint8_t)(seg.size() & 0xff);
  pseudo[39] = proto;
  std::vector<uint8_t> all(pseudo, pseudo + 40);
  all.insert(all.end(), seg.begin(), seg.end());
  CHECK(csumOver(all.data(), all.size()) == 0);
}

static void testIpv6BuildParse() {
  Addr src = addrFromString("fd89::1");
  Addr dst = addrFromString("2606:4700:4700::1111");
  CHECK(!src.v4 && !dst.v4);
  uint8_t payload[] = {1, 2, 3, 4, 5};
  auto pkt = buildIpv6Packet(src, dst, kProtoUDP, payload, sizeof(payload));
  CHECK(pkt.size() == 40 + sizeof(payload));
  CHECK(pkt[0] == 0x60);
  CHECK(pkt[6] == kProtoUDP);
  ParsedIp ip;
  CHECK(parseIpv6(pkt.data(), pkt.size(), ip));
  CHECK(ip.src == src && ip.dst == dst);
  CHECK(ip.proto == kProtoUDP);
  CHECK(ip.payloadLen == sizeof(payload));
  CHECK(memcmp(ip.payload, payload, sizeof(payload)) == 0);
  CHECK(!ip.moreFrags && ip.fragOffset == 0);

  // 非 IPv6 报文解析失败
  uint32_t s4 = ipv4FromString("10.0.0.1"), d4 = ipv4FromString("10.0.0.2");
  auto v4 = buildIpv4Packet(s4, d4, kProtoUDP, payload, sizeof(payload));
  CHECK(!parseIpv6(v4.data(), v4.size(), ip));
}

static void testIpv6TcpUdpChecksum() {
  Addr src = addrFromString("fd89::1");
  Addr dst = addrFromString("2606:4700:4700::1111");
  auto seg = buildTcpSegment(src, dst, 44444, 443, 1000, 2000,
                             kFlagSYN | kFlagACK, 4096, mssOption(1360),
                             (const uint8_t*)"v6", 2);
  verifyTransportChecksum6(src, dst, kProtoTCP, seg);
  TcpSegment out;
  CHECK(parseTcp(seg.data(), seg.size(), out));
  CHECK(out.sport == 44444 && out.dport == 443);

  auto udp = buildUdpPacket(src, dst, 1234, 53, (const uint8_t*)"dns", 3);
  verifyTransportChecksum6(src, dst, kProtoUDP, udp);
  UdpPacket uo;
  CHECK(parseUdp(udp.data(), udp.size(), uo));
  CHECK(uo.sport == 1234 && uo.dport == 53 && uo.payloadLen == 3);
}

static void testIpv6FragmentParse() {
  // 手工构造 IPv6 + 分片扩展头：next=44(frag)，frag 头内 next=17(UDP)，
  // 16 位 fragWord 布局 = [Res2|偏移13|Res1|M1]，M 是最低位（区别于 IPv4
  // 的 0x8000 MF 位）：首片 MF=1 offset=0 → 0x0001；ident 32 位 0xdeadbeef。
  std::vector<uint8_t> pkt(40 + 8 + 8, 0);
  pkt[0] = 0x60;
  pkt[4] = (uint8_t)((16 >> 8) & 0xff);
  pkt[5] = 16;                       // payload len = frag 头 8 + UDP 头 8
  pkt[6] = 44;                       // next header: fragment
  Addr src = addrFromString("fd89::1");
  Addr dst = addrFromString("2606:4700:4700::1111");
  memcpy(pkt.data() + 8, src.bytes, 16);
  memcpy(pkt.data() + 24, dst.bytes, 16);
  pkt[40] = 17;                      // frag 头内 next: UDP
  pkt[42] = 0x00; pkt[43] = 0x01;    // offset 0, M=1
  pkt[44] = 0xde; pkt[45] = 0xad;
  pkt[46] = 0xbe; pkt[47] = 0xef;    // 32 位 ident
  pkt[48] = 0x12; pkt[49] = 0x34;    // UDP sport/dport
  pkt[50] = 0x00; pkt[51] = 0x35;
  pkt[52] = 0; pkt[53] = 8;          // udpLen = 8（只有头，无数据）
  pkt[54] = 0xaa; pkt[55] = 0xbb;

  ParsedIp ip;
  CHECK(parseIpv6(pkt.data(), pkt.size(), ip));
  CHECK(ip.proto == kProtoUDP);
  CHECK(ip.fragId == 0xdeadbeef);
  CHECK(ip.moreFrags);
  CHECK(ip.fragOffset == 0);
  CHECK(ip.payloadLen == 8);
  CHECK(ip.payload[0] == 0x12 && ip.payload[1] == 0x34);
  UdpPacket u;
  CHECK(parseUdp(ip.payload, ip.payloadLen, u));
  CHECK(u.sport == 0x1234 && u.dport == 53);

  // 尾片：偏移字段 704（=88×8）→ 字节偏移 704，M=0 → fragWord 0x02c0
  pkt[42] = 0x02; pkt[43] = 0xc0;
  ParsedIp ip2;
  CHECK(parseIpv6(pkt.data(), pkt.size(), ip2));
  CHECK(!ip2.moreFrags);
  CHECK(ip2.fragOffset == 704);
}

static void testIcmp6EchoRoundtrip() {
  const char* payload = "v6ping";
  std::vector<uint8_t> echo(8 + strlen(payload), 0);
  echo[0] = 128;  // ICMPv6 echo request
  echo[4] = 0x56; echo[5] = 0x78;  // id
  echo[6] = 0; echo[7] = 3;        // seq
  memcpy(echo.data() + 8, payload, strlen(payload));
  Addr src = addrFromString("fd89::1");
  Addr dst = addrFromString("2606:4700:4700::1111");
  auto reply = buildIcmp6EchoReply(dst, src, echo.data(), echo.size());
  CHECK(reply.size() == echo.size());
  CHECK(reply[0] == 129);
  verifyTransportChecksum6(src, dst, kProtoICMP6, reply);
  IcmpPacket ip;
  CHECK(parseIcmp(reply.data(), reply.size(), ip));
  CHECK(ip.type == 129 && ip.id == 0x5678 && ip.seq == 3);
  CHECK(ip.payloadLen == strlen(payload));
}

int main() {
  CHECK(isPrivateIpv4(ipv4FromString("192.168.3.1")));
  CHECK(isPrivateIpv4(ipv4FromString("10.0.0.1")));
  CHECK(isPrivateIpv4(ipv4FromString("172.16.5.5")));
  CHECK(isPrivateIpv4(ipv4FromString("127.0.0.1")));
  CHECK(isPrivateIpv4(ipv4FromString("8.8.8.8")) == false);
  testIpBuildParse();
  testTcpChecksumRoundtrip();
  testUdpRoundtrip();
  testIcmpRoundtrip();
  testFragmentParse();
  testReassembleBasic();
  testReassembleDuplicateOverlap();
  testReassembleReap();
  testIpv6BuildParse();
  testIpv6TcpUdpChecksum();
  testIpv6FragmentParse();
  testIcmp6EchoRoundtrip();
  if (failures != 0) {
    printf("%d test(s) failed\n", failures);
    return 1;
  }
  printf("all packet tests passed\n");
  return 0;
}
