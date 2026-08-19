#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <vector>

#include "../src/dns_filter.h"
#include "../src/dns_parse.h"

using namespace dc;

static int failures = 0;
#define CHECK(cond)                                                    \
  do {                                                                 \
    if (!(cond)) {                                                     \
      printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);           \
      failures++;                                                      \
    }                                                                  \
  } while (0)

static std::vector<uint8_t> makeQuery(uint16_t qtype, uint16_t qid) {
  std::vector<uint8_t> q = {
      (uint8_t)(qid >> 8), (uint8_t)(qid & 0xff),
      0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
  };
  const char* name = "example.com";
  for (const char* p = name; *p;) {
    const char* dot = strchr(p, '.');
    size_t n = dot ? (size_t)(dot - p) : strlen(p);
    q.push_back((uint8_t)n);
    q.insert(q.end(), p, p + n);
    p = dot ? dot + 1 : p + n;
  }
  q.push_back(0);
  q.push_back((uint8_t)(qtype >> 8));
  q.push_back((uint8_t)(qtype & 0xff));
  q.push_back(0x00);
  q.push_back(0x01);
  return q;
}

static std::vector<uint8_t> makeAResponse(uint16_t qid, uint32_t ip) {
  auto q = makeQuery(1, qid);
  std::vector<uint8_t> r = q;
  r[2] = 0x81;  // QR + RD
  r[3] = 0x80;  // RA
  r[7] = 0x01;  // ANCOUNT=1
  // answer: pointer to name at offset 12, type A, class IN, ttl 60, rdlen 4
  const uint8_t answer[] = {
      0xc0, 0x0c,
      0x00, 0x01,
      0x00, 0x01,
      0x00, 0x00, 0x00, 0x3c,
      0x00, 0x04,
      (uint8_t)(ip & 0xff), (uint8_t)((ip >> 8) & 0xff),
      (uint8_t)((ip >> 16) & 0xff), (uint8_t)((ip >> 24) & 0xff)
  };
  r.insert(r.end(), answer, answer + sizeof(answer));
  return r;
}

int main() {
  auto aaaa = makeQuery(28, 0x1234);
  std::vector<uint8_t> resp;
  CHECK(dnsBuildAaaaEmptyResponse(aaaa.data(), aaaa.size(), resp));
  CHECK(resp.size() == aaaa.size());
  CHECK(resp[2] & 0x80);
  CHECK(resp[6] == 0 && resp[7] == 0);
  CHECK(memcmp(resp.data() + 12, aaaa.data() + 12, aaaa.size() - 12) == 0);

  auto a = makeQuery(1, 0x5678);
  std::vector<uint8_t> respA;
  CHECK(!dnsBuildAaaaEmptyResponse(a.data(), a.size(), respA));

  std::string domain;
  CHECK(dnsParseFirstQuestion(a.data(), a.size(), domain));
  CHECK(domain == "example.com");

  uint32_t ip = 0x04030201;  // 项目内部表示：1.2.3.4
  auto response = makeAResponse(0x5678, ip);
  std::vector<uint32_t> ips;
  CHECK(dnsExtractARecords(response.data(), response.size(), ips));
  CHECK(ips.size() == 1);
  CHECK(ips[0] == ip);

  // ---- DNS TTL 缓存 ----
  DnsCache cache;
  uint16_t qtypeA = 0;
  CHECK(dnsParseQuestionType(a.data(), a.size(), qtypeA));
  CHECK(qtypeA == 1);
  // 类型解析：AAAA 查询
  uint16_t qtypeAaaa = 0;
  CHECK(dnsParseQuestionType(aaaa.data(), aaaa.size(), qtypeAaaa));
  CHECK(qtypeAaaa == 28);
  // minTtl 解析：answer ttl=60
  uint32_t ttl = 0;
  CHECK(dnsParseMinTtl(response.data(), response.size(), ttl));
  CHECK(ttl == 60);
  // 无 answer 的响应
  std::vector<uint8_t> emptyResp = makeQuery(1, 0x9999);
  emptyResp[2] = 0x81;
  emptyResp[3] = 0x80;
  CHECK(!dnsParseMinTtl(emptyResp.data(), emptyResp.size(), ttl));

  // store + lookup：命中且 ID 被改写为本次查询 ID
  cache.store("example.com", 1, response, 60);
  std::vector<uint8_t> cached;
  CHECK(cache.lookup("example.com", 1, 0xABCD, cached));
  CHECK(cached.size() == response.size());
  CHECK(cached[0] == 0xAB && cached[1] == 0xCD);
  // 不同 qtype 不命中
  CHECK(!cache.lookup("example.com", 28, 0xABCD, cached));
  // 不同域名不命中
  CHECK(!cache.lookup("other.com", 1, 0xABCD, cached));
  // 过期条目不命中
  cache.store("expired.com", 1, response, 1);
  std::vector<uint8_t> cached2;
  CHECK(cache.lookup("expired.com", 1, 0x1234, cached2));
  sleep(2);
  CHECK(!cache.lookup("expired.com", 1, 0x1234, cached2));

  if (failures != 0) {
    printf("%d test(s) failed\n", failures);
    return 1;
  }
  printf("all dns tests passed\n");
  return 0;
}
