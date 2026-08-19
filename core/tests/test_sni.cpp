// SNI 嗅探单测：构造真实格式的 TLS ClientHello 验证解析。
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

#include "sni_sniffer.h"

using namespace dc;

static int g_fail = 0;

static void check(const std::string& name, const std::string& got,
                  const std::string& want) {
  if (got != want) {
    g_fail++;
    printf("FAIL %s: got '%s' want '%s'\n", name.c_str(), got.c_str(),
           want.c_str());
  } else {
    printf("PASS %s\n", name.c_str());
  }
}

static void put16(std::vector<uint8_t>& v, uint16_t x) {
  v.push_back((uint8_t)(x >> 8));
  v.push_back((uint8_t)(x & 0xff));
}

static void put24(std::vector<uint8_t>& v, uint32_t x) {
  v.push_back((uint8_t)(x >> 16));
  v.push_back((uint8_t)(x >> 8));
  v.push_back((uint8_t)(x & 0xff));
}

// 构造 ClientHello（TLS1.2/1.3 通用结构）。
static std::vector<uint8_t> buildClientHello(const std::string& sni,
                                             bool withSni,
                                             bool withSessionId) {
  std::vector<uint8_t> body;
  body.push_back(0x03);  // legacy_version
  body.push_back(0x03);
  for (int i = 0; i < 32; i++) body.push_back((uint8_t)(0xA0 + i));  // random
  if (withSessionId) {
    body.push_back(32);
    for (int i = 0; i < 32; i++) body.push_back((uint8_t)i);  // session_id
  } else {
    body.push_back(0);  // 无 session_id（TLS1.3 风格）
  }
  body.push_back(0x00);
  body.push_back(0x04);  // cipher_suites: 2 个
  body.push_back(0x13);
  body.push_back(0x01);
  body.push_back(0x13);
  body.push_back(0x02);
  body.push_back(0x01);
  body.push_back(0x00);  // compression: null

  // extensions
  std::vector<uint8_t> exts;
  if (withSni) {
    std::vector<uint8_t> sniExt;
    sniExt.push_back(0x00);  // name_type = host_name
    put16(sniExt, (uint16_t)sni.size());
    sniExt.insert(sniExt.end(), sni.begin(), sni.end());
    std::vector<uint8_t> sniList;
    put16(sniList, (uint16_t)sniExt.size());
    sniList.insert(sniList.end(), sniExt.begin(), sniExt.end());
    put16(exts, 0x0000);  // server_name
    put16(exts, (uint16_t)sniList.size());
    exts.insert(exts.end(), sniList.begin(), sniList.end());
  }
  // supported_versions (TLS1.3)
  put16(exts, 0x002b);
  put16(exts, 3);
  exts.push_back(2);
  exts.push_back(0x03);
  exts.push_back(0x04);
  // ALPN h2
  put16(exts, 0x0010);
  put16(exts, 3);
  exts.push_back(2);
  exts.push_back('h');
  exts.push_back('2');
  put16(body, (uint16_t)exts.size());
  body.insert(body.end(), exts.begin(), exts.end());

  std::vector<uint8_t> handshake;
  handshake.push_back(0x01);  // ClientHello
  put24(handshake, (uint32_t)body.size());
  handshake.insert(handshake.end(), body.begin(), body.end());

  std::vector<uint8_t> record;
  record.push_back(0x16);  // handshake record
  record.push_back(0x03);
  record.push_back(0x01);
  put16(record, (uint16_t)handshake.size());
  record.insert(record.end(), handshake.begin(), handshake.end());
  return record;
}

int main() {
  // 1. TLS1.3 风格（无 session_id）含 SNI
  auto ch = buildClientHello("www.x.com", true, false);
  check("tls13-sni", sniffTlsSni(ch.data(), ch.size()), "www.x.com");

  // 2. TLS1.2 风格（有 session_id）含 SNI，后面还有扩展
  auto ch2 = buildClientHello("example.com", true, true);
  check("tls12-sni", sniffTlsSni(ch2.data(), ch2.size()), "example.com");

  // 3. 无 SNI 扩展
  auto ch3 = buildClientHello("", false, false);
  check("no-sni-ext", sniffTlsSni(ch3.data(), ch3.size()), "");

  // 4. 非 TLS（HTTP GET）
  const char* http = "GET / HTTP/1.1\r\nHost: x.com\r\n";
  check("http", sniffTlsSni((const uint8_t*)http, strlen(http)), "");

  // 5. 截断的 record
  auto ch4 = buildClientHello("www.x.com", true, false);
  check("truncated", sniffTlsSni(ch4.data(), ch4.size() - 20), "");

  // 6. 空/过短
  check("empty", sniffTlsSni(nullptr, 0), "");
  check("short", sniffTlsSni(ch4.data(), 4), "");

  // 7. 恶意长度（超大 record 长度字段但实际数据短）——不应越界
  std::vector<uint8_t> evil = {0x16, 0x03, 0x01, 0xff, 0xff, 0x01, 0x00};
  check("evil-len", sniffTlsSni(evil.data(), evil.size()), "");

  if (g_fail) {
    printf("%d tests failed\n", g_fail);
    return 1;
  }
  printf("all sni tests passed\n");
  return 0;
}
