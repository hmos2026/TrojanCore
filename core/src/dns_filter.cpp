#include "dns_filter.h"

#include <cstring>
#include <ctime>

namespace dc {

namespace {

uint16_t read16(const uint8_t* p) {
  return (uint16_t)((p[0] << 8) | p[1]);
}

// 跳过 DNS 名称。支持普通 label 和压缩指针；返回问题段结束偏移。
bool skipDnsName(const uint8_t* p, size_t len, size_t& off) {
  while (off < len) {
    uint8_t l = p[off];
    if ((l & 0xc0) == 0xc0) {
      if (off + 1 >= len) return false;
      off += 2;
      return true;
    }
    if ((l & 0xc0) != 0) return false;
    if (l == 0) {
      off++;
      return true;
    }
    off += 1 + (size_t)l;
    if (off > len) return false;
  }
  return false;
}

}  // namespace

bool dnsBuildAaaaEmptyResponse(const uint8_t* payload, size_t len,
                               std::vector<uint8_t>& response) {
  if (payload == nullptr || len < 12) return false;
  uint16_t qdcount = read16(payload + 4);
  if (qdcount == 0) return false;

  size_t off = 12;
  bool hasAaaa = false;
  size_t questionEnd = 12;
  for (uint16_t i = 0; i < qdcount; i++) {
    if (!skipDnsName(payload, len, off)) return false;
    if (off + 4 > len) return false;
    uint16_t qtype = read16(payload + off);
    uint16_t qclass = read16(payload + off + 2);
    off += 4;
    questionEnd = off;
    if (qtype == 28 && qclass == 1) hasAaaa = true;
  }

  // 仅处理单问题 AAAA 查询；避免误伤 A+AAAA 合并查询。
  if (!hasAaaa || qdcount != 1) return false;

  response.resize(12 + (questionEnd - 12));
  memcpy(response.data(), payload, 12);
  uint16_t flags = (read16(payload + 2) & 0x0100) | 0x8000;  // QR=1，保留 RD
  response[2] = (uint8_t)(flags >> 8);
  response[3] = (uint8_t)(flags & 0xff);
  response[4] = payload[4];
  response[5] = payload[5];
  memset(response.data() + 6, 0, 6);  // AN/NS/AR = 0
  if (questionEnd > 12) {
    memcpy(response.data() + 12, payload + 12, questionEnd - 12);
  }
  return true;
}

bool DnsCache::lookup(const std::string& qname, uint16_t qtype, uint16_t queryId,
                      std::vector<uint8_t>& response) {
  std::lock_guard<std::mutex> lock(mu_);
  std::string key = qname + ":" + std::to_string(qtype);
  auto it = entries_.find(key);
  if (it == entries_.end()) return false;
  if (it->second.expiresAt <= (int64_t)time(nullptr)) {
    entries_.erase(it);
    return false;
  }
  response = it->second.response;
  // 缓存响应的 ID 是原查询的 ID，改写为本次查询的 ID。
  if (response.size() >= 2) {
    response[0] = (uint8_t)(queryId >> 8);
    response[1] = (uint8_t)(queryId & 0xff);
  }
  return true;
}

void DnsCache::store(const std::string& qname, uint16_t qtype,
                     const std::vector<uint8_t>& response, uint32_t ttl) {
  std::lock_guard<std::mutex> lock(mu_);
  uint32_t t = (ttl > 0) ? ttl : 60;
  std::string key = qname + ":" + std::to_string(qtype);
  Entry e;
  e.response = response;
  e.expiresAt = (int64_t)time(nullptr) + t;
  entries_[key] = std::move(e);
  // 防止异常域名风暴撑爆内存。
  if (entries_.size() > 512) {
    entries_.erase(entries_.begin());
  }
}

void DnsCache::reap(int64_t now) {
  std::lock_guard<std::mutex> lock(mu_);
  for (auto it = entries_.begin(); it != entries_.end();) {
    if (it->second.expiresAt <= now) {
      it = entries_.erase(it);
    } else {
      ++it;
    }
  }
}

void DnsCache::clear() {
  std::lock_guard<std::mutex> lock(mu_);
  entries_.clear();
}

}  // namespace dc
