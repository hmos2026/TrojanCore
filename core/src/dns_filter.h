#pragma once

#include <cstdint>
#include <cstddef>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

namespace dc {

// 如果 payload 是包含 AAAA 查询的普通 DNS 请求，构造一个“无 AAAA 记录”
// 的空响应（保留 question section），返回 true。这用于阻止浏览器通过
// IPv6 直连绕过 IPv4-only VPN。
bool dnsBuildAaaaEmptyResponse(const uint8_t* payload, size_t len,
                               std::vector<uint8_t>& response);

// DNS 响应 TTL 缓存：重复域名查询直接回内存缓存，避免每次走隧道往返
// 8.8.8.8（约 100ms+）。key = 域名 + 查询类型。
class DnsCache {
 public:
  // 命中且未过期：把缓存响应拷给调用方并把 ID 改写为本次查询 ID，返回 true。
  bool lookup(const std::string& qname, uint16_t qtype, uint16_t queryId,
              std::vector<uint8_t>& response);
  // 存入缓存；ttl <= 0 时用默认 60s（无 TTL 的响应也做短缓存防抖）。
  void store(const std::string& qname, uint16_t qtype,
             const std::vector<uint8_t>& response, uint32_t ttl);
  // 清理过期条目（engine 主循环周期调用）。
  void reap(int64_t now);
  // 清空全部缓存（PAC 规则重载时调用：旧缓存可能含污染/过时结果）。
  void clear();

 private:
  struct Entry {
    std::vector<uint8_t> response;
    int64_t expiresAt = 0;
  };
  std::mutex mu_;
  std::unordered_map<std::string, Entry> entries_;
};

}  // namespace dc
