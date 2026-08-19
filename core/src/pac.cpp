#include "pac.h"

#include <algorithm>
#include <cctype>
#include <mutex>
#include <sstream>
#include <string>
#include <vector>

namespace dc {
#include "pac_domains.inc"
}  // namespace dc

namespace dc {
namespace {

std::vector<std::string> g_embedded;
std::once_flag g_once;

struct PacRuntime {
  bool enabled = true;
  std::vector<std::string> customProxy;
  std::vector<std::string> customDirect;
  std::vector<std::string> downloaded;
};

PacRuntime g_rt;
std::mutex g_pacMu;

void loadEmbedded() {
  g_embedded.reserve(kPacProxyDomainCount);
  for (unsigned int i = 0; i < kPacProxyDomainCount; i++) {
    g_embedded.emplace_back(kPacProxyDomains[i]);
  }
  std::sort(g_embedded.begin(), g_embedded.end());
}

std::string toLower(std::string s) {
  std::transform(s.begin(), s.end(), s.begin(),
                 [](unsigned char c) { return (char)std::tolower(c); });
  return s;
}

std::vector<std::string> splitDomains(const std::string& text) {
  std::vector<std::string> out;
  std::stringstream ss(text);
  std::string line;
  while (std::getline(ss, line)) {
    std::stringstream ls(line);
    std::string item;
    while (std::getline(ls, item, ',')) {
      std::string d = toLower(item);
      size_t b = d.find_first_not_of(" \t\r\n");
      size_t e = d.find_last_not_of(" \t\r\n");
      if (b == std::string::npos) continue;
      d = d.substr(b, e - b + 1);
      if (!d.empty()) out.push_back(d);
    }
  }
  std::sort(out.begin(), out.end());
  out.erase(std::unique(out.begin(), out.end()), out.end());
  return out;
}

bool matchAny(const std::string& domain, const std::vector<std::string>& rules) {
  if (rules.empty()) return false;
  std::string d = toLower(domain);
  // 逐级后缀匹配：www.google.com -> google.com -> com
  size_t start = 0;
  while (start < d.size()) {
    std::string suffix = d.substr(start);
    if (std::binary_search(rules.begin(), rules.end(), suffix)) return true;
    size_t dot = suffix.find('.');
    if (dot == std::string::npos) break;
    start += dot + 1;
  }
  return false;
}

// 自定义规则的双向匹配：规则带 www 前缀时也能命中裸域查询
// （规则 www.xvideos.red 命中查询 xvideos.red）。仅用于自定义列表
// （量小）；内置 GFWList 规则均为裸域，无需反向。
bool matchParentOf(const std::string& domain, const std::vector<std::string>& rules) {
  if (rules.empty()) return false;
  std::string d = toLower(domain);
  for (const std::string& r : rules) {
    size_t dot = r.find('.');
    if (dot == std::string::npos || dot + 1 >= r.size()) continue;
    if (r.compare(dot + 1, std::string::npos, d) == 0) return true;
  }
  return false;
}

// ---------- PAC 原文解析 ----------

struct PacParser {
  const std::string& s;
  size_t i = 0;
  bool ok = true;

  explicit PacParser(const std::string& text) : s(text) {}

  void skipWs() {
    while (i < s.size() && std::isspace((unsigned char)s[i])) i++;
  }

  bool expect(char c) {
    skipWs();
    if (i >= s.size() || s[i] != c) return false;
    i++;
    return true;
  }

  bool parseString(std::string& out) {
    skipWs();
    if (i >= s.size() || s[i] != '"') return false;
    i++;
    out.clear();
    while (i < s.size()) {
      char c = s[i++];
      if (c == '"') return true;
      if (c == '\\' && i < s.size()) {
        char e = s[i++];
        if (e == 'n') out += '\n';
        else if (e == 't') out += '\t';
        else out += e;
      } else {
        out += c;
      }
    }
    return false;
  }

  bool skipBalancedArray() {
    if (!expect('[')) return false;
    int depth = 1;
    std::string ignored;
    while (i < s.size()) {
      char c = s[i];
      if (c == '"') {
        if (!parseString(ignored)) return false;
        continue;
      }
      if (c == '[') {
        depth++;
      } else if (c == ']') {
        depth--;
        if (depth == 0) {
          i++;
          return true;
        }
      }
      i++;
    }
    return false;
  }

  // 提取当前数组中的所有字符串（数组元素必须均为字符串）。
  bool collectStrings(std::vector<std::string>& out) {
    if (!expect('[')) return false;
    std::string item;
    while (true) {
      skipWs();
      if (i >= s.size()) return false;
      if (s[i] == ']') {
        i++;
        return true;
      }
      if (s[i] == ',') {
        i++;
        continue;
      }
      if (!parseString(item)) return false;
      out.push_back(toLower(item));
    }
  }
};

bool extractProxyDomains(const std::string& text, std::vector<std::string>& out) {
  size_t p = text.find("var rules");
  if (p == std::string::npos) return false;
  p = text.find('[', p);
  if (p == std::string::npos) return false;

  PacParser parser(text);
  parser.i = p;
  if (!parser.expect('[')) return false;        // rules 顶层
  if (!parser.skipBalancedArray()) return false; // rules[0]
  if (!parser.expect(',')) return false;
  if (!parser.expect('[')) return false;        // rules[1]
  if (!parser.skipBalancedArray()) return false; // rules[1][0]
  if (!parser.expect(',')) return false;
  return parser.collectStrings(out);             // rules[1][1]
}

std::string escapeJson(const std::string& s) {
  std::string out;
  for (char c : s) {
    switch (c) {
      case '"': out += "\\\""; break;
      case '\\': out += "\\\\"; break;
      case '\n': out += "\\n"; break;
      case '\r': out += "\\r"; break;
      default: out += c;
    }
  }
  return out;
}

}  // namespace

void pacInit() {
  std::call_once(g_once, loadEmbedded);
}

void pacConfigure(bool enabled, const std::string& customProxy,
                  const std::string& customDirect,
                  const std::string& downloadedPac) {
  std::vector<std::string> dl;
  if (!downloadedPac.empty()) {
    extractProxyDomains(downloadedPac, dl);
    std::sort(dl.begin(), dl.end());
    dl.erase(std::unique(dl.begin(), dl.end()), dl.end());
  }
  std::lock_guard<std::mutex> lock(g_pacMu);
  g_rt.enabled = enabled;
  g_rt.customProxy = splitDomains(customProxy);
  g_rt.customDirect = splitDomains(customDirect);
  g_rt.downloaded = std::move(dl);
}

bool pacIsProxyDomain(const std::string& domain) {
  pacInit();
  std::lock_guard<std::mutex> lock(g_pacMu);
  if (!g_rt.enabled) return false;
  // 显式加入代理列表的域名优先（含 .cn：用户手动加的就走代理）。
  if (matchAny(domain, g_rt.customProxy) ||
      matchParentOf(domain, g_rt.customProxy)) return true;
  // .cn 域名默认直连（国内服务，避免 PAC 误判）。
  if (domain.size() > 3 && domain.compare(domain.size() - 3, 3, ".cn") == 0) {
    return false;
  }
  if (matchAny(domain, g_rt.customDirect) ||
      matchParentOf(domain, g_rt.customDirect)) return false;
  if (matchAny(domain, g_rt.downloaded)) return true;
  return matchAny(domain, g_embedded);
}

std::string pacParseTextToJson(const std::string& pacText) {
  std::vector<std::string> domains;
  if (!extractProxyDomains(pacText, domains)) {
    return "{\"error\":\"PAC parse failed\"}";
  }
  std::sort(domains.begin(), domains.end());
  domains.erase(std::unique(domains.begin(), domains.end()), domains.end());
  std::string json = "{\"count\":" + std::to_string(domains.size()) + ",\"domains\":[";
  for (size_t i = 0; i < domains.size(); i++) {
    if (i > 0) json += ",";
    json += "\"" + escapeJson(domains[i]) + "\"";
  }
  json += "]}";
  return json;
}

size_t pacDomainCount() {
  pacInit();
  std::lock_guard<std::mutex> lock(g_pacMu);
  return g_embedded.size() + g_rt.downloaded.size() + g_rt.customProxy.size();
}

}  // namespace dc
