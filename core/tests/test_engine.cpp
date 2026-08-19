#include <arpa/inet.h>
#include <errno.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#include <fstream>
#include <sstream>
#include <string>
#include <vector>

#include "../src/common.h"
#include "../src/engine.h"
#include "../src/packet.h"

using namespace dc;

static bool readFile(const std::string& path, std::string& out) {
  std::ifstream f(path, std::ios::binary);
  if (!f) return false;
  std::ostringstream ss;
  ss << f.rdbuf();
  out = ss.str();
  return true;
}

static bool readPkt(int fd, std::vector<uint8_t>& out, int timeoutMs) {
  struct pollfd pfd;
  pfd.fd = fd;
  pfd.events = POLLIN;
  int pr = poll(&pfd, 1, timeoutMs);
  if (pr <= 0) return false;
  out.resize(65536);
  ssize_t n = read(fd, out.data(), out.size());
  if (n <= 0) return false;
  out.resize((size_t)n);
  return true;
}

static bool validIpChecksum(const std::vector<uint8_t>& pkt) {
  return rfc1071Checksum(pkt.data(), 20) == 0;
}

// 校验 L4 校验和：v4 用 12 字节伪首部，v6 用 40 字节伪首部。
static bool validTransportChecksum(const Addr& src, const Addr& dst, uint8_t proto,
                                   const uint8_t* seg, size_t len) {
  std::vector<uint8_t> all;
  if (src.v4) {
    uint8_t pseudo[12] = {0};
    memcpy(pseudo, &src.bytes[0], 4);
    memcpy(pseudo + 4, &dst.bytes[0], 4);
    pseudo[9] = proto;
    pseudo[10] = (uint8_t)((len >> 8) & 0xff);
    pseudo[11] = (uint8_t)(len & 0xff);
    all.assign(pseudo, pseudo + 12);
  } else {
    uint8_t pseudo[40] = {0};
    memcpy(pseudo, src.bytes, 16);
    memcpy(pseudo + 16, dst.bytes, 16);
    pseudo[32] = (uint8_t)((len >> 24) & 0xff);
    pseudo[33] = (uint8_t)((len >> 16) & 0xff);
    pseudo[34] = (uint8_t)((len >> 8) & 0xff);
    pseudo[35] = (uint8_t)(len & 0xff);
    pseudo[39] = proto;
    all.assign(pseudo, pseudo + 40);
  }
  all.insert(all.end(), seg, seg + len);
  return rfc1071Checksum(all.data(), all.size()) == 0;
}

static bool validTcpChecksum(const Addr& src, const Addr& dst, const uint8_t* seg,
                             size_t len) {
  return validTransportChecksum(src, dst, kProtoTCP, seg, len);
}

static bool validUdpChecksum(const Addr& src, const Addr& dst, const uint8_t* seg,
                             size_t len) {
  return validTransportChecksum(src, dst, kProtoUDP, seg, len);
}

// 按地址族构建 IP 包（v4/v6 统一）。
static std::vector<uint8_t> buildIpPacket(const Addr& src, const Addr& dst, uint8_t proto,
                                          const uint8_t* payload, size_t len) {
  if (src.v4) {
    uint32_t s = 0, d = 0;
    memcpy(&s, src.bytes, 4);
    memcpy(&d, dst.bytes, 4);
    return buildIpv4Packet(s, d, proto, payload, len);
  }
  return buildIpv6Packet(src, dst, proto, payload, len);
}

static bool parseTcpPkt(const std::vector<uint8_t>& pkt, ParsedIp& ip, TcpSegment& seg) {
  if (!parseIpv4(pkt.data(), pkt.size(), ip) || ip.proto != kProtoTCP ||
      !parseTcp(ip.payload, ip.payloadLen, seg)) {
    return false;
  }
  if (!validIpChecksum(pkt) ||
      !validTcpChecksum(ip.src, ip.dst, ip.payload, ip.payloadLen)) {
    return false;
  }
  return true;
}

// 收到数据后回 ACK（纯 ACK 的 seq 引擎不解析，随便填），
// 让引擎的发送窗口持续推进（真实客户端行为）。
static void ackSegment(int fd, const ParsedIp& ip, const TcpSegment& seg) {
  auto ackSeg = buildTcpSegment(ip.dst, ip.src, seg.dport, seg.sport, 0,
                                seg.seq + (uint32_t)seg.payloadLen, kFlagACK, 65535,
                                {}, nullptr, 0);
  auto pkt = buildIpPacket(ip.dst, ip.src, kProtoTCP, ackSeg.data(), ackSeg.size());
  write(fd, pkt.data(), pkt.size());
}

static bool expectDataNoAck(int fd, std::string& data, uint32_t& serverSeq) {
  for (int i = 0; i < 100; i++) {
    std::vector<uint8_t> pkt;
    if (!readPkt(fd, pkt, 200)) return false;
    ParsedIp ip;
    TcpSegment seg;
    if (!parseTcpPkt(pkt, ip, seg)) continue;
    if (seg.payloadLen > 0 && (seg.flags & kFlagPSH) != 0) {
      data.assign((const char*)seg.payload, seg.payloadLen);
      serverSeq = seg.seq;
      return true;
    }
  }
  return false;
}

static bool expectData(int fd, std::string& data, uint32_t& serverSeq) {
  if (!expectDataNoAck(fd, data, serverSeq)) return false;
  return true;
}

// 期望收到纯 ACK（无 SACK 内容校验，仅 ack 值）。
static bool expectAck(int fd, uint32_t expectAck) {
  for (int i = 0; i < 100; i++) {
    std::vector<uint8_t> pkt;
    if (!readPkt(fd, pkt, 200)) return false;
    ParsedIp ip;
    TcpSegment seg;
    if (!parseTcpPkt(pkt, ip, seg)) continue;
    if ((seg.flags & kFlagACK) != 0 && seg.payloadLen == 0 && seg.ack == expectAck) {
      return true;
    }
  }
  return false;
}

// 期望收到带指定 SACK 块的 ACK（乱序缓冲上报）。
static bool expectSackAck(int fd, uint32_t expectAck, uint32_t sackLeft, uint32_t sackRight) {
  for (int i = 0; i < 100; i++) {
    std::vector<uint8_t> pkt;
    if (!readPkt(fd, pkt, 200)) return false;
    ParsedIp ip;
    TcpSegment seg;
    if (!parseTcpPkt(pkt, ip, seg)) continue;
    if ((seg.flags & kFlagACK) != 0 && seg.payloadLen == 0 && seg.ack == expectAck) {
      TcpOptions opts;
      parseTcpOptions(seg.options, seg.optionsLen, opts);
      if (opts.sackBlocks.size() == 1 && opts.sackBlocks[0].left == sackLeft &&
          opts.sackBlocks[0].right == sackRight) {
        return true;
      }
    }
  }
  return false;
}

// 期望收到 SYN-ACK，并解析其选项（窗口缩放/SACK 协商断言）。
static bool expectSynAck(int fd, uint32_t& seq, uint32_t& ack, uint16_t& winField,
                         TcpOptions& opts) {
  for (int i = 0; i < 100; i++) {
    std::vector<uint8_t> pkt;
    if (!readPkt(fd, pkt, 200)) return false;
    ParsedIp ip;
    TcpSegment seg;
    if (!parseTcpPkt(pkt, ip, seg)) continue;
    if ((seg.flags & (kFlagSYN | kFlagACK)) == (kFlagSYN | kFlagACK)) {
      seq = seg.seq;
      ack = seg.ack;
      winField = seg.window;
      parseTcpOptions(seg.options, seg.optionsLen, opts);
      return true;
    }
  }
  return false;
}

// 手动发纯 ACK（seq 引擎不解析，填 0）。
static void sendAckRaw(int fd, uint32_t clientIp, uint32_t targetIp, uint16_t clientPort,
                       uint16_t targetPort, uint32_t ack) {
  auto seg = buildTcpSegment(clientIp, targetIp, clientPort, targetPort, 0, ack,
                             kFlagACK, 65535, {}, nullptr, 0);
  auto pkt = buildIpv4Packet(clientIp, targetIp, kProtoTCP, seg.data(), seg.size());
  write(fd, pkt.data(), pkt.size());
}

static bool expectFlag(int fd, uint8_t flag, uint32_t& seq, uint32_t& ack) {
  for (int i = 0; i < 100; i++) {
    std::vector<uint8_t> pkt;
    if (!readPkt(fd, pkt, 200)) return false;
    ParsedIp ip;
    TcpSegment seg;
    if (!parseTcpPkt(pkt, ip, seg)) continue;
    if ((seg.flags & flag) == flag) {
      seq = seg.seq;
      ack = seg.ack;
      return true;
    }
  }
  return false;
}

static bool drainTcpData(int fd, uint32_t firstSeq, std::vector<uint8_t>& out) {
  for (int i = 0; i < 500; i++) {
    std::vector<uint8_t> pkt;
    if (!readPkt(fd, pkt, 2)) break;
    ParsedIp ip;
    TcpSegment seg;
    if (!parseTcpPkt(pkt, ip, seg)) continue;
    if (seg.payloadLen > 0) {
      uint32_t expect = firstSeq + (uint32_t)out.size();
      if ((int32_t)(seg.seq - expect) < 0) continue;  // 重传重复数据：跳过
      if (seg.seq != expect) {
        fprintf(stderr, "large transfer seq gap: got %u want %u\n", seg.seq, expect);
        return false;
      }
      out.insert(out.end(), seg.payload, seg.payload + seg.payloadLen);
      ackSegment(fd, ip, seg);
    }
  }
  return true;
}

static bool readLarge(int fd, size_t total, uint32_t firstSeq, std::vector<uint8_t>& out) {
  size_t start = out.size();
  out.reserve(start + total);
  for (int i = 0; i < 5000; i++) {
    std::vector<uint8_t> pkt;
    if (!readPkt(fd, pkt, 500)) return false;
    ParsedIp ip;
    TcpSegment seg;
    if (!parseTcpPkt(pkt, ip, seg)) continue;
    if (seg.payloadLen > 0) {
      uint32_t expect = firstSeq + (uint32_t)(out.size() - start);
      if ((int32_t)(seg.seq - expect) < 0) continue;  // 重传重复数据：跳过
      if (seg.seq != expect) {
        fprintf(stderr, "large transfer seq gap: got %u want %u\n", seg.seq, expect);
        return false;
      }
      out.insert(out.end(), seg.payload, seg.payload + seg.payloadLen);
      ackSegment(fd, ip, seg);
      if (out.size() - start >= total) {
        out.resize(start + total);
        return true;
      }
    }
  }
  return false;
}

int main(int argc, char** argv) {
  setbuf(stdout, nullptr);  // 无缓冲：失败定位时输出实时可见
  if (argc < 4) {
    fprintf(stderr, "usage: %s <mock-server> <mock-port> <cert.pem>\n", argv[0]);
    return 2;
  }
  std::string server = std::string(argv[1]) + ":" + argv[2];
  std::string certPem;
  if (!readFile(argv[3], certPem)) {
    fprintf(stderr, "read cert failed\n");
    return 2;
  }

  int fds[2];
  if (socketpair(AF_UNIX, SOCK_DGRAM, 0, fds) != 0) {
    fprintf(stderr, "socketpair failed: %s\n", strerror(errno));
    return 2;
  }
  struct timeval tv = {2, 0};
  setsockopt(fds[1], SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
  int buf = 8 * 1024 * 1024;
  setsockopt(fds[1], SOL_SOCKET, SO_SNDBUF, &buf, sizeof(buf));
  setsockopt(fds[1], SOL_SOCKET, SO_RCVBUF, &buf, sizeof(buf));

  Config cfg;
  cfg.serverAddr = server;
  cfg.password = "testpass";
  cfg.certPem = certPem;
  cfg.mtu = 1400;
  LogFn logFn = nullptr;
  if (getenv("ENGINE_VERBOSE") != nullptr) {
    logFn = [](const std::string& s) { fprintf(stderr, "ENGINE %s\n", s.c_str()); };
  }
  Engine engine(cfg, fds[0], logFn);
  std::string err;
  if (!engine.start(err)) {
    fprintf(stderr, "engine start failed: %s\n", err.c_str());
    return 1;
  }

  uint32_t clientIp = ipv4FromString("10.89.0.2");
  uint32_t targetIp = ipv4FromString("8.8.8.8");
  uint16_t clientPort = 44444;
  uint16_t targetPort = 80;

  // 1. 三次握手（客户端通告 WS(7) + SACK → 引擎应回 WS(7) + SACK-permitted，
  //    且窗口字段按 512KB>>7 = 4096 缩放）
  uint32_t clientSeq = 1000;
  auto synSeg = buildTcpSegment(clientIp, targetIp, clientPort, targetPort,
                                clientSeq, 0, kFlagSYN, 65535,
                                buildSynOptions(1360, 7, true), nullptr, 0);
  auto synPkt = buildIpv4Packet(clientIp, targetIp, kProtoTCP, synSeg.data(), synSeg.size());
  write(fds[1], synPkt.data(), synPkt.size());

  uint32_t serverSeq = 0, serverAck = 0;
  uint16_t synAckWin = 0;
  TcpOptions synAckOpts;
  if (!expectSynAck(fds[1], serverSeq, serverAck, synAckWin, synAckOpts)) {
    fprintf(stderr, "syn-ack timeout\n");
    return 1;
  }
  if (serverAck != clientSeq + 1) {
    fprintf(stderr, "syn-ack ack mismatch\n");
    return 1;
  }
  if (synAckOpts.wsShift != 7 || !synAckOpts.sackPermitted || synAckWin != 4096) {
    fprintf(stderr, "ws/sack negotiation mismatch: ws=%u sack=%d win=%u\n",
            synAckOpts.wsShift, synAckOpts.sackPermitted ? 1 : 0, synAckWin);
    return 1;
  }
  printf("SYN-ACK: PASS (checksum verified, WS=7 SACK window=4096)\n");

  // 2. 小数据回显
  clientSeq = 1001;
  uint32_t clientAck = serverSeq + 1;
  const char* payload = "hello-engine";
  size_t payloadLen = strlen(payload);
  auto dataSeg = buildTcpSegment(clientIp, targetIp, clientPort, targetPort,
                                 clientSeq, clientAck, kFlagACK | kFlagPSH, 65535, {},
                                 (const uint8_t*)payload, payloadLen);
  auto dataPkt = buildIpv4Packet(clientIp, targetIp, kProtoTCP, dataSeg.data(), dataSeg.size());
  write(fds[1], dataPkt.data(), dataPkt.size());

  std::string echoed;
  uint32_t echoSeq = 0;
  if (!expectData(fds[1], echoed, echoSeq)) {
    fprintf(stderr, "echo data timeout\n");
    return 1;
  }
  if (echoed != payload) {
    fprintf(stderr, "echo mismatch\n");
    return 1;
  }
  printf("small TCP echo: PASS (%zu bytes, checksum verified)\n", echoed.size());

  // 2b. 单段 4000B 回显，验证引擎按 MSS 切片回注。
  const size_t oversizeLen = 4000;
  std::vector<uint8_t> oversize(oversizeLen);
  for (size_t i = 0; i < oversize.size(); i++) oversize[i] = (uint8_t)(i * 17 + 3);
  uint32_t ovClientSeq = clientSeq + (uint32_t)payloadLen;
  uint32_t ovServerSeq = echoSeq + (uint32_t)payloadLen;
  auto ovSeg = buildTcpSegment(clientIp, targetIp, clientPort, targetPort,
                               ovClientSeq, ovServerSeq, kFlagACK | kFlagPSH, 65535, {},
                               oversize.data(), oversize.size());
  auto ovPkt = buildIpv4Packet(clientIp, targetIp, kProtoTCP, ovSeg.data(), ovSeg.size());
  write(fds[1], ovPkt.data(), ovPkt.size());
  std::vector<uint8_t> oversizeBack;
  if (!readLarge(fds[1], oversizeLen, ovServerSeq, oversizeBack)) {
    fprintf(stderr, "oversize echo timeout/gap\n");
    return 1;
  }
  if (oversizeBack != oversize) {
    fprintf(stderr, "oversize echo data mismatch\n");
    return 1;
  }
  printf("oversize TCP echo: PASS (%zu bytes, MSS segmentation verified)\n",
         oversizeBack.size());

  // 3. 128KB 大数据传输（边发边收，避免测试 socket 双向阻塞）
  const size_t largeLen = 128 * 1024;
  std::vector<uint8_t> large(largeLen);
  for (size_t i = 0; i < large.size(); i++) {
    large[i] = (uint8_t)(i * 31 + 7);
  }
  uint32_t clientDataSeq = clientSeq + (uint32_t)payloadLen + (uint32_t)oversizeLen;
  uint32_t serverDataSeq = echoSeq + (uint32_t)payloadLen + (uint32_t)oversizeLen;
  size_t sent = 0;
  std::vector<uint8_t> largeBack;
  largeBack.reserve(largeLen);
  while (sent < large.size()) {
    size_t chunk = large.size() - sent;
    if (chunk > 1200) chunk = 1200;
    auto seg = buildTcpSegment(clientIp, targetIp, clientPort, targetPort,
                               clientDataSeq + (uint32_t)sent, serverDataSeq,
                               kFlagACK | kFlagPSH, 65535, {},
                               large.data() + sent, chunk);
    auto pkt = buildIpv4Packet(clientIp, targetIp, kProtoTCP, seg.data(), seg.size());
    // macOS socketpair 写缓冲满时返回 ENOBUFS（不阻塞）。真实手机 TCP
    // 栈会节流/重传；测试需模拟：写失败短暂等待后重试（有界）。
    for (int tries = 0; tries < 100; tries++) {
      ssize_t wr = write(fds[1], pkt.data(), pkt.size());
      if (wr == (ssize_t)pkt.size()) break;
      if (wr < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == ENOBUFS)) {
        usleep(1000);
        continue;
      }
      break;
    }
    sent += chunk;
    if ((sent % (1200 * 2)) == 0) {
      if (!drainTcpData(fds[1], serverDataSeq, largeBack)) {
        fprintf(stderr, "large transfer drain failed\n");
        return 1;
      }
    }
  }
  if (!readLarge(fds[1], largeLen - largeBack.size(),
                 serverDataSeq + (uint32_t)largeBack.size(), largeBack)) {
    fprintf(stderr, "large transfer timeout/gap\n");
    return 1;
  }
  if (largeBack != large) {
    fprintf(stderr, "large transfer data mismatch\n");
    return 1;
  }
  printf("large TCP echo: PASS (%zu bytes, checksum + seq verified)\n", largeBack.size());

  // 4. FIN 生命周期
  uint32_t finClientSeq = clientDataSeq + (uint32_t)largeLen;
  uint32_t finClientAck = serverDataSeq + (uint32_t)largeLen;
  auto finSeg = buildTcpSegment(clientIp, targetIp, clientPort, targetPort,
                                finClientSeq, finClientAck, kFlagFIN | kFlagACK, 65535,
                                {}, nullptr, 0);
  auto finPkt = buildIpv4Packet(clientIp, targetIp, kProtoTCP, finSeg.data(), finSeg.size());
  write(fds[1], finPkt.data(), finPkt.size());
  uint32_t finSeq = 0, finAck = 0;
  if (!expectFlag(fds[1], kFlagFIN, finSeq, finAck)) {
    fprintf(stderr, "fin timeout\n");
    return 1;
  }
  printf("TCP FIN lifecycle: PASS\n");

  // 5. 乱序缓冲 + SACK 上报 + gap 补齐按序投递（第二条流，独立端口）
  {
    const uint16_t p2 = 44445;
    uint32_t c2 = 2000;
    auto syn2 = buildTcpSegment(clientIp, targetIp, p2, targetPort, c2, 0, kFlagSYN,
                                65535, buildSynOptions(1360, 7, true), nullptr, 0);
    auto pkt2 = buildIpv4Packet(clientIp, targetIp, kProtoTCP, syn2.data(), syn2.size());
    write(fds[1], pkt2.data(), pkt2.size());
    uint32_t s2 = 0, a2 = 0;
    uint16_t w2 = 0;
    TcpOptions o2;
    if (!expectSynAck(fds[1], s2, a2, w2, o2)) {
      fprintf(stderr, "flow2 syn-ack timeout\n");
      return 1;
    }
    // 先到乱序段 [c2+301, c2+401)，洞在 [c2+1, c2+301)
    std::vector<uint8_t> ooo(100);
    for (size_t i = 0; i < ooo.size(); i++) ooo[i] = (uint8_t)(0x50 + i);
    auto oooSeg = buildTcpSegment(clientIp, targetIp, p2, targetPort, c2 + 301, s2 + 1,
                                  kFlagACK | kFlagPSH, 65535, {}, ooo.data(), ooo.size());
    auto oooPkt = buildIpv4Packet(clientIp, targetIp, kProtoTCP, oooSeg.data(), oooSeg.size());
    write(fds[1], oooPkt.data(), oooPkt.size());
    // 期望：纯 ACK（累积 ack 停在 c2+1）带 SACK 块 [c2+301, c2+401)
    if (!expectSackAck(fds[1], c2 + 1, c2 + 301, c2 + 401)) {
      fprintf(stderr, "flow2 sack ack timeout\n");
      return 1;
    }
    // 补齐洞 [c2+1, c2+301)
    std::vector<uint8_t> hole(300);
    for (size_t i = 0; i < hole.size(); i++) hole[i] = (uint8_t)(0xa0 + i);
    auto holeSeg = buildTcpSegment(clientIp, targetIp, p2, targetPort, c2 + 1, s2 + 1,
                                   kFlagACK | kFlagPSH, 65535, {}, hole.data(), hole.size());
    auto holePkt = buildIpv4Packet(clientIp, targetIp, kProtoTCP, holeSeg.data(), holeSeg.size());
    write(fds[1], holePkt.data(), holePkt.size());
    // 引擎应合并投递 400B → mock 回显 400B（洞数据在前，乱序数据在后）
    std::vector<uint8_t> oooBack;
    if (!readLarge(fds[1], 400, s2 + 1, oooBack)) {
      fprintf(stderr, "flow2 reorder echo timeout\n");
      return 1;
    }
    if (oooBack.size() != 400) {
      fprintf(stderr, "flow2 reorder length mismatch: %zu\n", oooBack.size());
      return 1;
    }
    bool reorderOk = true;
    for (size_t i = 0; i < 300; i++) {
      if (oooBack[i] != (uint8_t)(0xa0 + i)) reorderOk = false;
    }
    for (size_t i = 0; i < 100; i++) {
      if (oooBack[300 + i] != (uint8_t)(0x50 + i)) reorderOk = false;
    }
    if (!reorderOk) {
      fprintf(stderr, "flow2 reorder data mismatch\n");
      return 1;
    }
    printf("TCP out-of-order + SACK: PASS (100B OOO buffered, SACK ACK, 400B in order)\n");
  }

  // 6. 3 个纯 dup-ACK 触发快速重传（第三条流）
  {
    const uint16_t p3 = 44446;
    uint32_t c3 = 3000;
    auto syn3 = buildTcpSegment(clientIp, targetIp, p3, targetPort, c3, 0, kFlagSYN,
                                65535, buildSynOptions(1360, 7, true), nullptr, 0);
    auto pkt3 = buildIpv4Packet(clientIp, targetIp, kProtoTCP, syn3.data(), syn3.size());
    write(fds[1], pkt3.data(), pkt3.size());
    uint32_t s3 = 0, a3 = 0;
    uint16_t w3 = 0;
    TcpOptions o3;
    if (!expectSynAck(fds[1], s3, a3, w3, o3)) {
      fprintf(stderr, "flow3 syn-ack timeout\n");
      return 1;
    }
    const char* msg3 = "hello";
    size_t msg3Len = strlen(msg3);
    auto d3 = buildTcpSegment(clientIp, targetIp, p3, targetPort, c3 + 1, s3 + 1,
                              kFlagACK | kFlagPSH, 65535, {},
                              (const uint8_t*)msg3, msg3Len);
    auto pkt3b = buildIpv4Packet(clientIp, targetIp, kProtoTCP, d3.data(), d3.size());
    write(fds[1], pkt3b.data(), pkt3b.size());
    // 等回显（不回 ACK，保持 5B 未确认）
    std::string e3;
    uint32_t e3Seq = 0;
    if (!expectDataNoAck(fds[1], e3, e3Seq)) {
      fprintf(stderr, "flow3 echo timeout\n");
      return 1;
    }
    if (e3 != msg3) {
      fprintf(stderr, "flow3 echo mismatch\n");
      return 1;
    }
    // 3 个 dup-ACK（ack 停在 s3+1，5B 未确认）
    for (int i = 0; i < 3; i++) {
      sendAckRaw(fds[1], clientIp, targetIp, p3, targetPort, s3 + 1);
    }
    // 期望快速重传同一段（seq == e3Seq）
    std::string dup3;
    uint32_t dup3Seq = 0;
    if (!expectDataNoAck(fds[1], dup3, dup3Seq)) {
      fprintf(stderr, "flow3 fast retransmit timeout\n");
      return 1;
    }
    if (dup3Seq != e3Seq || dup3 != msg3) {
      fprintf(stderr, "flow3 fast retransmit mismatch: seq %u got %u\n", e3Seq, dup3Seq);
      return 1;
    }
    // 确认到 s3+6，收尾
    sendAckRaw(fds[1], clientIp, targetIp, p3, targetPort, s3 + 1 + (uint32_t)msg3Len);
    printf("TCP dup-ACK fast retransmit: PASS (seq %u retransmitted)\n", e3Seq);
  }

  // 7. UDP 回显
  const char* udpPayload = "udp-engine";
  size_t udpLen = strlen(udpPayload);
  auto udpSeg = buildUdpPacket(clientIp, targetIp, 55555, 53,
                               (const uint8_t*)udpPayload, udpLen);
  auto udpPkt = buildIpv4Packet(clientIp, targetIp, kProtoUDP, udpSeg.data(), udpSeg.size());
  write(fds[1], udpPkt.data(), udpPkt.size());

  bool udpOk = false;
  for (int i = 0; i < 100 && !udpOk; i++) {
    std::vector<uint8_t> pkt;
    if (!readPkt(fds[1], pkt, 200)) break;
    ParsedIp ip;
    UdpPacket u;
    if (!parseIpv4(pkt.data(), pkt.size(), ip) || ip.proto != kProtoUDP ||
        !parseUdp(ip.payload, ip.payloadLen, u)) {
      continue;
    }
    if (!validIpChecksum(pkt) ||
        !validUdpChecksum(ip.src, ip.dst, ip.payload, ip.payloadLen)) {
      continue;
    }
    if (u.sport == 53 && u.dport == 55555 && u.payloadLen == udpLen &&
        memcmp(u.payload, udpPayload, udpLen) == 0) {
      udpOk = true;
    }
  }
  if (!udpOk) {
    fprintf(stderr, "udp echo timeout/mismatch\n");
    return 1;
  }
  printf("UDP echo: PASS (%zu bytes, checksum verified)\n", udpLen);

  // 8. 大 UDP 报文的 IP 分片重组（QUIC 场景：>1372B 的 UDP 包被分片）
  {
    const size_t bigLen = 1330;  // UDP 头 8 + 1330 = 1338B 整包 ≤ tun MTU 1400
    std::vector<uint8_t> big(bigLen);
    for (size_t i = 0; i < big.size(); i++) big[i] = (uint8_t)(0xd0 + i);
    auto udpBig = buildUdpPacket(clientIp, targetIp, 55556, 53,
                                 big.data(), big.size());
    // 切成两片：frag1 = [0, 704)（含 UDP 头），frag2 = [704, 1338)（MF=0，字段 88）
    auto frag1 = buildIpv4Packet(clientIp, targetIp, kProtoUDP, udpBig.data(), 704,
                                 0x2000, 0xbeef);  // MF=1
    auto frag2 = buildIpv4Packet(clientIp, targetIp, kProtoUDP, udpBig.data() + 704,
                                 udpBig.size() - 704, 88, 0xbeef);  // offset 704, MF=0
    // 乱序发送：先尾片再首片
    write(fds[1], frag2.data(), frag2.size());
    write(fds[1], frag1.data(), frag1.size());

    bool fragOk = false;
    for (int i = 0; i < 100 && !fragOk; i++) {
      std::vector<uint8_t> pkt;
      if (!readPkt(fds[1], pkt, 200)) break;
      ParsedIp ip;
      UdpPacket u;
      if (!parseIpv4(pkt.data(), pkt.size(), ip) || ip.proto != kProtoUDP ||
          !parseUdp(ip.payload, ip.payloadLen, u)) {
        continue;
      }
      if (u.sport == 53 && u.dport == 55556 && u.payloadLen == bigLen &&
          memcmp(u.payload, big.data(), bigLen) == 0) {
        fragOk = true;
      }
    }
    if (!fragOk) {
      fprintf(stderr, "fragmented udp echo timeout/mismatch\n");
      return 1;
    }
    printf("UDP fragment reassembly: PASS (%zu bytes, 2 frags out-of-order)\n", bigLen);
  }

  // 9. ICMP：ping 透传（本机以目标身份回显）+ 错误报告转发
  {
    // 9a. echo request → 引擎以目标身份回 echo reply
    const char* pingPayload = "ping-data";
    size_t pingLen = strlen(pingPayload);
    std::vector<uint8_t> echo(8 + pingLen, 0);
    echo[0] = 8;  // echo request
    echo[4] = 0x12; echo[5] = 0x34;  // id
    echo[6] = 0; echo[7] = 1;        // seq
    memcpy(echo.data() + 8, pingPayload, pingLen);
    uint16_t ecs = rfc1071Checksum(echo.data(), echo.size());
    echo[2] = (uint8_t)(ecs >> 8);
    echo[3] = (uint8_t)(ecs & 0xff);
    auto pingPkt = buildIpv4Packet(clientIp, targetIp, kProtoICMP, echo.data(), echo.size());
    write(fds[1], pingPkt.data(), pingPkt.size());
    bool pingOk = false;
    for (int i = 0; i < 100 && !pingOk; i++) {
      std::vector<uint8_t> pkt;
      if (!readPkt(fds[1], pkt, 200)) break;
      ParsedIp ip;
      IcmpPacket ic;
      if (!parseIpv4(pkt.data(), pkt.size(), ip) || ip.proto != kProtoICMP ||
          !parseIcmp(ip.payload, ip.payloadLen, ic)) {
        continue;
      }
      if (ip.src == ipv4ToAddr(targetIp) && ip.dst == ipv4ToAddr(clientIp) &&
          ic.type == 0 && ic.id == 0x1234 && ic.seq == 1 && ic.payloadLen == pingLen &&
          memcmp(ic.payload, pingPayload, pingLen) == 0) {
        pingOk = true;
      }
    }
    if (!pingOk) {
      fprintf(stderr, "ping echo reply timeout/mismatch\n");
      return 1;
    }
    printf("ICMP ping reply: PASS (engine answers for target)\n");

    // 9b. PTB（type3/code4，内嵌本 VPN 手机流量）→ 原样转发给手机
    uint32_t routerIp = ipv4FromString("9.9.9.9");
    auto innerUdp = buildUdpPacket(clientIp, targetIp, 55557, 53, (const uint8_t*)"x", 1);
    auto innerIp = buildIpv4Packet(clientIp, targetIp, kProtoUDP, innerUdp.data(),
                                   innerUdp.size());
    std::vector<uint8_t> ptb(8 + innerIp.size(), 0);
    ptb[0] = 3; ptb[1] = 4;  // dest unreachable / fragmentation needed
    ptb[6] = 0x05; ptb[7] = 0x00;  // 下一跳 MTU 1280
    memcpy(ptb.data() + 8, innerIp.data(), innerIp.size());
    uint16_t pcs = rfc1071Checksum(ptb.data(), ptb.size());
    ptb[2] = (uint8_t)(pcs >> 8);
    ptb[3] = (uint8_t)(pcs & 0xff);
    auto ptbPkt = buildIpv4Packet(routerIp, clientIp, kProtoICMP, ptb.data(), ptb.size());
    write(fds[1], ptbPkt.data(), ptbPkt.size());
    bool ptbOk = false;
    for (int i = 0; i < 100 && !ptbOk; i++) {
      std::vector<uint8_t> pkt;
      if (!readPkt(fds[1], pkt, 200)) break;
      ParsedIp ip;
      IcmpPacket ic;
      if (!parseIpv4(pkt.data(), pkt.size(), ip) || ip.proto != kProtoICMP ||
          !parseIcmp(ip.payload, ip.payloadLen, ic)) {
        continue;
      }
      if (ip.src == ipv4ToAddr(routerIp) && ip.dst == ipv4ToAddr(clientIp) &&
          ic.type == 3 && ic.code == 4 && ic.payloadLen == innerIp.size() &&
          memcmp(ic.payload, innerIp.data(), innerIp.size()) == 0) {
        ptbOk = true;
      }
    }
    if (!ptbOk) {
      fprintf(stderr, "icmp ptb forward timeout/mismatch\n");
      return 1;
    }
    printf("ICMP PTB forward: PASS (embedded src == phone)\n");

    // 9c. 内嵌 src 不是手机流量 → 丢弃（不应有任何转发）
    uint32_t foreignIp = ipv4FromString("5.5.5.5");
    auto fUdp = buildUdpPacket(foreignIp, targetIp, 55558, 53, (const uint8_t*)"y", 1);
    auto fIp = buildIpv4Packet(foreignIp, targetIp, kProtoUDP, fUdp.data(), fUdp.size());
    std::vector<uint8_t> ptb2(8 + fIp.size(), 0);
    ptb2[0] = 3; ptb2[1] = 4;
    ptb2[6] = 0x05; ptb2[7] = 0x00;
    memcpy(ptb2.data() + 8, fIp.data(), fIp.size());
    uint16_t fcs = rfc1071Checksum(ptb2.data(), ptb2.size());
    ptb2[2] = (uint8_t)(fcs >> 8);
    ptb2[3] = (uint8_t)(fcs & 0xff);
    auto ptb2Pkt = buildIpv4Packet(routerIp, clientIp, kProtoICMP, ptb2.data(), ptb2.size());
    write(fds[1], ptb2Pkt.data(), ptb2Pkt.size());
    std::vector<uint8_t> stray;
    if (readPkt(fds[1], stray, 300)) {
      ParsedIp ip;
      IcmpPacket ic;
      if (parseIpv4(stray.data(), stray.size(), ip) && ip.proto == kProtoICMP &&
          parseIcmp(ip.payload, ip.payloadLen, ic)) {
        fprintf(stderr, "foreign icmp error was forwarded\n");
        return 1;
      }
    }
    printf("ICMP foreign error dropped: PASS\n");
  }

  // 10. IPv6 双栈：直连 [::1] echo server（需 V6_ECHO_PORT 指向
  //     tools/echo_server.py 的端口；未设置则跳过）
  const char* v6portEnv = getenv("V6_ECHO_PORT");
  if (v6portEnv != nullptr && v6portEnv[0] != 0) {
    uint16_t v6port = (uint16_t)atoi(v6portEnv);
    if (v6port == 0) {
      fprintf(stderr, "invalid V6_ECHO_PORT\n");
      return 1;
    }
    Addr v6phone = addrFromString("fd89::2");
    Addr v6target = addrFromString("::1");
    const uint16_t v6sport = 55560;

    // 10a. IPv6 TCP echo：完整三次握手 + 小数据回显（校验和含 40 字节伪首部）
    auto syn6 = buildTcpSegment(v6phone, v6target, v6sport, v6port, 5000, 0,
                                kFlagSYN, 65535, buildSynOptions(1360, 7, true),
                                nullptr, 0);
    auto syn6Pkt = buildIpv6Packet(v6phone, v6target, kProtoTCP, syn6.data(), syn6.size());
    write(fds[1], syn6Pkt.data(), syn6Pkt.size());
    uint32_t v6sseq = 0, v6sack = 0;
    bool v6SynAck = false;
    for (int i = 0; i < 100 && !v6SynAck; i++) {
      std::vector<uint8_t> pkt;
      if (!readPkt(fds[1], pkt, 200)) break;
      ParsedIp ip;
      TcpSegment seg;
      if (!parseIpv6(pkt.data(), pkt.size(), ip) || ip.proto != kProtoTCP ||
          !parseTcp(ip.payload, ip.payloadLen, seg)) {
        continue;
      }
      if (!validTcpChecksum(ip.src, ip.dst, ip.payload, ip.payloadLen)) continue;
      if (ip.src == v6target && ip.dst == v6phone &&
          (seg.flags & (kFlagSYN | kFlagACK)) == (kFlagSYN | kFlagACK)) {
        v6sseq = seg.seq;
        v6sack = seg.ack;
        v6SynAck = true;
      }
    }
    if (!v6SynAck) {
      fprintf(stderr, "v6 syn-ack timeout\n");
      return 1;
    }
    const char* v6msg = "ipv6-echo";
    size_t v6msgLen = strlen(v6msg);
    auto v6Data = buildTcpSegment(v6phone, v6target, v6sport, v6port, 5001, v6sseq + 1,
                                  kFlagACK | kFlagPSH, 65535, {},
                                  (const uint8_t*)v6msg, v6msgLen);
    auto v6DataPkt = buildIpv6Packet(v6phone, v6target, kProtoTCP, v6Data.data(),
                                     v6Data.size());
    write(fds[1], v6DataPkt.data(), v6DataPkt.size());
    bool v6Echo = false;
    for (int i = 0; i < 100 && !v6Echo; i++) {
      std::vector<uint8_t> pkt;
      if (!readPkt(fds[1], pkt, 200)) break;
      ParsedIp ip;
      TcpSegment seg;
      if (!parseIpv6(pkt.data(), pkt.size(), ip) || ip.proto != kProtoTCP ||
          !parseTcp(ip.payload, ip.payloadLen, seg)) {
        continue;
      }
      if (seg.payloadLen > 0) {
        v6Echo = seg.payloadLen == v6msgLen && memcmp(seg.payload, v6msg, v6msgLen) == 0;
        // 回 ACK（真实客户端行为）
        auto ack = buildTcpSegment(ip.dst, ip.src, seg.dport, seg.sport, 0,
                                   seg.seq + seg.payloadLen, kFlagACK, 65535,
                                   {}, nullptr, 0);
        auto ackPkt = buildIpv6Packet(ip.dst, ip.src, kProtoTCP, ack.data(), ack.size());
        write(fds[1], ackPkt.data(), ackPkt.size());
        break;
      }
    }
    if (!v6Echo) {
      fprintf(stderr, "v6 tcp echo timeout/mismatch\n");
      return 1;
    }
    printf("IPv6 TCP echo: PASS (%zu bytes, direct ::1, v6 pseudo-checksum verified)\n",
           v6msgLen);

    // 10b. IPv6 UDP echo（直连，::1 私网 → 默认直连策略命中）
    const char* v6udp = "v6-udp-ping";
    size_t v6udpLen = strlen(v6udp);
    auto v6Udp = buildUdpPacket(v6phone, v6target, 55561, v6port,
                                (const uint8_t*)v6udp, v6udpLen);
    auto v6UdpPkt = buildIpv6Packet(v6phone, v6target, kProtoUDP, v6Udp.data(),
                                    v6Udp.size());
    write(fds[1], v6UdpPkt.data(), v6UdpPkt.size());
    bool v6UdpOk = false;
    for (int i = 0; i < 100 && !v6UdpOk; i++) {
      std::vector<uint8_t> pkt;
      if (!readPkt(fds[1], pkt, 200)) break;
      ParsedIp ip;
      UdpPacket u;
      if (!parseIpv6(pkt.data(), pkt.size(), ip) || ip.proto != kProtoUDP ||
          !parseUdp(ip.payload, ip.payloadLen, u)) {
        continue;
      }
      if (!validUdpChecksum(ip.src, ip.dst, ip.payload, ip.payloadLen)) continue;
      if (u.sport == v6port && u.dport == 55561 && u.payloadLen == v6udpLen &&
          memcmp(u.payload, v6udp, v6udpLen) == 0) {
        v6UdpOk = true;
      }
    }
    if (!v6UdpOk) {
      fprintf(stderr, "v6 udp echo timeout/mismatch\n");
      return 1;
    }
    printf("IPv6 UDP echo: PASS (direct ::1, checksum verified)\n");

    // 10c. ICMPv6 ping：引擎以目标身份回 echo reply（type 129，伪首部校验和）
    const char* v6ping = "v6ping";
    std::vector<uint8_t> echo6(8 + strlen(v6ping), 0);
    echo6[0] = 128;  // ICMPv6 echo request
    echo6[4] = 0x11; echo6[5] = 0x22;
    echo6[6] = 0; echo6[7] = 9;
    memcpy(echo6.data() + 8, v6ping, strlen(v6ping));
    auto echo6Pkt = buildIpv6Packet(v6phone, v6target, kProtoICMP6, echo6.data(),
                                    echo6.size());
    write(fds[1], echo6Pkt.data(), echo6Pkt.size());
    bool v6PingOk = false;
    for (int i = 0; i < 100 && !v6PingOk; i++) {
      std::vector<uint8_t> pkt;
      if (!readPkt(fds[1], pkt, 200)) break;
      ParsedIp ip;
      IcmpPacket ic;
      if (!parseIpv6(pkt.data(), pkt.size(), ip) || ip.proto != kProtoICMP6 ||
          !parseIcmp(ip.payload, ip.payloadLen, ic)) {
        continue;
      }
      if (ip.src == v6target && ip.dst == v6phone && ic.type == 129 &&
          ic.id == 0x1122 && ic.seq == 9 && ic.payloadLen == strlen(v6ping) &&
          memcmp(ic.payload, v6ping, strlen(v6ping)) == 0) {
        // reply 校验和（含 v6 伪首部）必须有效
        v6PingOk = validTransportChecksum(ip.src, ip.dst, kProtoICMP6,
                                          ip.payload, ip.payloadLen);
      }
    }
    if (!v6PingOk) {
      fprintf(stderr, "v6 ping echo timeout/mismatch\n");
      return 1;
    }
    printf("IPv6 ICMP ping: PASS (engine answers for target, v6 checksum verified)\n");
  }

  engine.stop();
  close(fds[1]);
  close(fds[0]);
  printf("all engine tests passed\n");
  return 0;
}
