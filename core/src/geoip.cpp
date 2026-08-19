#include "geoip.h"

#include <arpa/inet.h>

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <mutex>
#include <string>
#include <vector>

#include "common.h"

namespace dc {
#include "chnroutes.inc"
}  // namespace dc

namespace dc {
namespace {

struct Prefix {
  uint32_t addr;  // 主机字节序的“常规”IPv4 数值（首字节在高位）
  uint32_t mask;
};

std::vector<Prefix> g_prefixes;
std::once_flag g_once;

// ipv4FromString 返回“网络字节序原样存入 uint32_t”的形式；
// 在小端机器上转换为常规数值做二分（首字节在高位）。
inline uint32_t toKey(uint32_t ip) {
  return ntohl(ip);
}

void loadPrefixes() {
  g_prefixes.reserve(kCnroutesCount);
  for (unsigned int i = 0; i < kCnroutesCount; i++) {
    std::string line(kCnroutes[i]);
    size_t slash = line.find('/');
    if (slash == std::string::npos) continue;
    uint32_t addr = ipv4FromString(line.substr(0, slash));
    int bits = atoi(line.c_str() + slash + 1);
    if (bits < 0 || bits > 32) continue;
    Prefix p;
    p.addr = toKey(addr);
    p.mask = (bits == 0) ? 0 : (0xffffffffU << (32 - bits));
    g_prefixes.push_back(p);
  }
  std::sort(g_prefixes.begin(), g_prefixes.end(),
            [](const Prefix& a, const Prefix& b) { return a.addr < b.addr; });
}

}  // namespace

void geoipInit() {
  std::call_once(g_once, loadPrefixes);
}

bool geoipIsCN(uint32_t ip) {
  geoipInit();
  uint32_t key = toKey(ip);
  auto it = std::upper_bound(g_prefixes.begin(), g_prefixes.end(), key,
                             [](uint32_t value, const Prefix& p) { return value < p.addr; });
  if (it == g_prefixes.begin()) return false;
  --it;
  return (key & it->mask) == it->addr;
}

size_t geoipCount() {
  geoipInit();
  return g_prefixes.size();
}

}  // namespace dc
