#include "sni_sniffer.h"

#include <cstring>

namespace dc {

namespace {

// ClientHello 解析：按 TLS 规范逐字段跳过，最后在扩展里找
// server_name (0x0000) 扩展并提取第一个 name（host_name 类型 0）。
// 任何字段越界都返回 false（数据不完整或不是 ClientHello）。
bool parseClientHelloSni(const uint8_t* p, size_t len, size_t bodyLen,
                         std::string& out) {
  // p 指向 handshake body 起点（record 的 payload 里 handshake header 之后）
  size_t end = bodyLen < len ? bodyLen : len;
  size_t i = 0;

  // legacy_version(2) + random(32)
  i += 2 + 32;
  if (i + 1 > end) return false;

  // session_id
  uint8_t sidLen = p[i];
  i += 1 + sidLen;
  if (i + 2 > end) return false;

  // cipher_suites
  uint16_t csLen = (uint16_t)((p[i] << 8) | p[i + 1]);
  i += 2 + csLen;
  if (i + 1 > end) return false;

  // compression_methods
  uint8_t cmLen = p[i];
  i += 1 + cmLen;
  if (i + 2 > end) return false;

  // extensions
  uint16_t extLen = (uint16_t)((p[i] << 8) | p[i + 1]);
  i += 2;
  size_t extEnd = i + extLen;
  if (extEnd > end) return false;

  while (i + 4 <= extEnd) {
    uint16_t type = (uint16_t)((p[i] << 8) | p[i + 1]);
    uint16_t elen = (uint16_t)((p[i + 2] << 8) | p[i + 3]);
    i += 4;
    if (i + elen > extEnd) return false;
    if (type == 0x0000) {
      // server_name: list(2) + name_type(1) + name_len(2) + name
      const uint8_t* q = p + i;
      size_t qlen = elen;
      if (qlen < 3) return false;
      uint16_t listLen = (uint16_t)((q[0] << 8) | q[1]);
      if (listLen + 2 > qlen) return false;
      size_t j = 2;
      if (j + 3 > qlen || q[j] != 0x00) return false;  // 只要 host_name
      uint16_t nameLen = (uint16_t)((q[j + 1] << 8) | q[j + 2]);
      j += 3;
      if (j + nameLen > qlen || nameLen == 0) return false;
      out.assign(reinterpret_cast<const char*>(q + j), nameLen);
      return true;
    }
    i += elen;
  }
  return false;  // 无 SNI 扩展
}

}  // namespace

std::string sniffTlsSni(const uint8_t* data, size_t len) {
  if (len < 5) return {};
  // TLS record：type(1)=0x16(handshake) + version(2) + length(2)
  if (data[0] != 0x16) return {};
  size_t recordLen = ((size_t)data[3] << 8) | data[4];
  size_t total = 5 + recordLen;
  if (len < total) return {};  // record 不完整：放弃（避免误判）

  const uint8_t* p = data + 5;
  size_t rest = recordLen;
  if (rest < 4 || p[0] != 0x01) return {};  // 必须是 ClientHello
  size_t hsLen = ((size_t)p[1] << 16) | ((size_t)p[2] << 8) | p[3];
  if (hsLen + 4 > rest) return {};

  std::string out;
  if (parseClientHelloSni(p + 4, rest - 4, hsLen, out)) {
    return out;
  }
  return {};
}

}  // namespace dc
