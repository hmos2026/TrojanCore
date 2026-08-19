#include "dns_parse.h"

#include <cstring>

namespace dc {

namespace {

uint16_t read16(const uint8_t* p) {
  return (uint16_t)((p[0] << 8) | p[1]);
}

// 解码 DNS 名称，支持压缩指针。返回名称结束后的偏移（若经过压缩指针，
// 返回指针字段之后的偏移，符合 DNS 报文顺序消费语义）。
bool decodeName(const uint8_t* pkt, size_t len, size_t& off, std::string& out) {
  out.clear();
  size_t cur = off;
  size_t jumps = 0;
  bool jumped = false;
  while (cur < len) {
    uint8_t l = pkt[cur];
    if ((l & 0xc0) == 0xc0) {
      if (cur + 1 >= len) return false;
      uint16_t ptr = (uint16_t)(((l & 0x3f) << 8) | pkt[cur + 1]);
      if (ptr >= len) return false;
      if (!jumped) off = cur + 2;
      cur = ptr;
      jumped = true;
      if (++jumps > 16) return false;
      continue;
    }
    if ((l & 0xc0) != 0) return false;
    cur++;
    if (l == 0) {
      if (!jumped) off = cur;
      return true;
    }
    if (cur + l > len) return false;
    if (!out.empty()) out += '.';
    for (uint8_t i = 0; i < l; i++) {
      char c = (char)pkt[cur + i];
      if (c >= 'A' && c <= 'Z') c = (char)(c - 'A' + 'a');
      out += c;
    }
    cur += l;
  }
  return false;
}

bool skipName(const uint8_t* pkt, size_t len, size_t& off) {
  std::string ignored;
  return decodeName(pkt, len, off, ignored);
}

}  // namespace

bool dnsParseFirstQuestion(const uint8_t* pkt, size_t len, std::string& domain) {
  if (pkt == nullptr || len < 12) return false;
  uint16_t qd = read16(pkt + 4);
  if (qd == 0) return false;
  size_t off = 12;
  if (!skipName(pkt, len, off)) return false;
  std::string name;
  // 重新从 12 解析一次以获得名称内容。
  size_t nameOff = 12;
  if (!decodeName(pkt, len, nameOff, name)) return false;
  domain = name;
  return true;
}

bool dnsParseQuestionType(const uint8_t* pkt, size_t len, uint16_t& qtype) {
  if (pkt == nullptr || len < 12) return false;
  uint16_t qd = read16(pkt + 4);
  if (qd == 0) return false;
  size_t off = 12;
  if (!skipName(pkt, len, off)) return false;
  if (off + 4 > len) return false;
  qtype = read16(pkt + off);
  return true;
}

bool dnsParseMinTtl(const uint8_t* pkt, size_t len, uint32_t& minTtl) {
  if (pkt == nullptr || len < 12) return false;
  if ((pkt[2] & 0x80) == 0) return false;  // 只处理响应
  uint16_t qd = read16(pkt + 4);
  uint16_t an = read16(pkt + 6);
  size_t off = 12;
  for (uint16_t i = 0; i < qd; i++) {
    if (!skipName(pkt, len, off)) return false;
    if (off + 4 > len) return false;
    off += 4;
  }
  bool found = false;
  uint32_t best = UINT32_MAX;
  for (uint16_t i = 0; i < an; i++) {
    if (!skipName(pkt, len, off)) return false;
    if (off + 10 > len) return false;
    uint32_t ttl = 0;
    ttl |= (uint32_t)pkt[off + 4] << 24;
    ttl |= (uint32_t)pkt[off + 5] << 16;
    ttl |= (uint32_t)pkt[off + 6] << 8;
    ttl |= (uint32_t)pkt[off + 7];
    uint16_t rdlen = read16(pkt + off + 8);
    off += 10;
    if (off + rdlen > len) return false;
    if (ttl < best) best = ttl;
    found = true;
    off += rdlen;
  }
  if (!found) return false;
  minTtl = best;
  return true;
}

bool dnsExtractARecords(const uint8_t* pkt, size_t len, std::vector<uint32_t>& ips) {
  ips.clear();
  if (pkt == nullptr || len < 12) return false;
  if ((pkt[2] & 0x80) == 0) return false;  // 只处理响应
  uint16_t qd = read16(pkt + 4);
  uint16_t an = read16(pkt + 6);
  size_t off = 12;
  for (uint16_t i = 0; i < qd; i++) {
    if (!skipName(pkt, len, off)) return false;
    if (off + 4 > len) return false;
    off += 4;
  }
  for (uint16_t i = 0; i < an; i++) {
    if (!skipName(pkt, len, off)) return false;
    if (off + 10 > len) return false;
    uint16_t type = read16(pkt + off);
    uint16_t rdlen = read16(pkt + off + 8);
    off += 10;
    if (off + rdlen > len) return false;
    if (type == 1 && rdlen == 4) {
      uint32_t ip = 0;
      memcpy(&ip, pkt + off, 4);
      ips.push_back(ip);
    }
    off += rdlen;
  }
  return true;
}

bool dnsExtractAaaaRecords(const uint8_t* pkt, size_t len, std::vector<Addr>& addrs) {
  addrs.clear();
  if (pkt == nullptr || len < 12) return false;
  if ((pkt[2] & 0x80) == 0) return false;  // 只处理响应
  uint16_t qd = read16(pkt + 4);
  uint16_t an = read16(pkt + 6);
  size_t off = 12;
  for (uint16_t i = 0; i < qd; i++) {
    if (!skipName(pkt, len, off)) return false;
    if (off + 4 > len) return false;
    off += 4;
  }
  for (uint16_t i = 0; i < an; i++) {
    if (!skipName(pkt, len, off)) return false;
    if (off + 10 > len) return false;
    uint16_t type = read16(pkt + off);
    uint16_t rdlen = read16(pkt + off + 8);
    off += 10;
    if (off + rdlen > len) return false;
    if (type == 28 && rdlen == 16) {
      Addr a;
      a.v4 = false;
      memcpy(a.bytes, pkt + off, 16);
      addrs.push_back(a);
    }
    off += rdlen;
  }
  return true;
}

}  // namespace dc
