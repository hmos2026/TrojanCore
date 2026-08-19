#include "core_api.h"

#include <cstdlib>
#include <cstring>
#include <mutex>
#include <string>
#include <vector>

#include "common.h"
#include "engine.h"
#include "pac.h"

namespace {

std::mutex g_mu;
dc::Engine* g_engine = nullptr;
std::string g_lastError;

std::string jsonEscape(const std::string& s) {
  std::string out;
  out.reserve(s.size() + 8);
  for (char c : s) {
    switch (c) {
      case '"':
        out += "\\\"";
        break;
      case '\\':
        out += "\\\\";
        break;
      case '\n':
        out += "\\n";
        break;
      case '\r':
        out += "\\r";
        break;
      default:
        out += c;
    }
  }
  return out;
}

}  // namespace

extern "C" int dc_core_start(const char* serverAddr, const char* password,
                             const char* certPem, int mtu, int split, int tunFd) {
  std::lock_guard<std::mutex> lock(g_mu);
  if (g_engine != nullptr) {
    g_engine->stop();
    delete g_engine;
    g_engine = nullptr;
  }
  g_lastError.clear();
  dc::Config cfg;
  cfg.serverAddr = serverAddr != nullptr ? serverAddr : "";
  cfg.password = password != nullptr ? password : "";
  cfg.certPem = certPem != nullptr ? certPem : "";
  cfg.mtu = mtu > 0 ? mtu : 1400;
  cfg.split = split != 0;

  auto* eng = new dc::Engine(cfg, tunFd, nullptr);
  std::string err;
  if (!eng->start(err)) {
    g_lastError = err;
    delete eng;
    return -1;
  }
  g_engine = eng;
  return 0;
}

extern "C" int dc_core_configure_pac(int enabled, const char* customProxy,
                                      const char* customDirect,
                                      const char* downloadedPac) {
  dc::pacConfigure(enabled != 0,
                   customProxy != nullptr ? customProxy : "",
                   customDirect != nullptr ? customDirect : "",
                   downloadedPac != nullptr ? downloadedPac : "");
  // 规则变化 = 旧数据全部作废：清 DNS 缓存与强制隧道 IP 标记，
  // 否则"加入代理"后浏览器仍命中规则变更前缓存的（可能被污染的）结果。
  std::lock_guard<std::mutex> lock(g_mu);
  if (g_engine != nullptr) {
    g_engine->clearDnsCache();
  }
  return 0;
}

extern "C" int dc_core_configure_udp_relay(int enabled, const char* serverAddr,
                                            const char* token) {
  std::lock_guard<std::mutex> lock(g_mu);
  if (g_engine != nullptr) {
    g_engine->configureUdpRelay(enabled != 0,
                                serverAddr != nullptr ? serverAddr : "",
                                token != nullptr ? token : "");
  }
  return 0;
}

// 轻量 JSON 数组解析：["host:port", ...]，提取引号字符串。
static std::vector<std::string> parseStringList(const char* json) {
  std::vector<std::string> out;
  if (json == nullptr) return out;
  const char* p = json;
  while (*p) {
    if (*p == '"') {
      const char* start = ++p;
      while (*p && *p != '"') p++;
      if (*p == '"') {
        out.emplace_back(start, (size_t)(p - start));
        p++;
      }
    } else {
      p++;
    }
  }
  return out;
}

extern "C" int dc_core_configure_servers(const char* listJson) {
  std::lock_guard<std::mutex> lock(g_mu);
  if (g_engine == nullptr) return -1;
  g_engine->configureServers(parseStringList(listJson));
  return 0;
}

extern "C" int dc_core_set_kill_switch(int enabled) {
  std::lock_guard<std::mutex> lock(g_mu);
  if (g_engine != nullptr) {
    g_engine->setKillSwitch(enabled != 0);
  }
  return 0;
}

extern "C" char* dc_core_parse_pac(const char* pacText) {
  std::string json = dc::pacParseTextToJson(pacText != nullptr ? pacText : "");
  char* out = (char*)malloc(json.size() + 1);
  if (out == nullptr) return nullptr;
  memcpy(out, json.c_str(), json.size() + 1);
  return out;
}

extern "C" int dc_core_stop(void) {
  std::lock_guard<std::mutex> lock(g_mu);
  if (g_engine != nullptr) {
    g_engine->stop();
    delete g_engine;
    g_engine = nullptr;
  }
  g_lastError.clear();
  return 0;
}

extern "C" char* dc_core_failed_list(void) {
  std::lock_guard<std::mutex> lock(g_mu);
  std::string json = g_engine != nullptr ? g_engine->failedListJson() : "[]";
  char* out = (char*)malloc(json.size() + 1);
  if (out == nullptr) return nullptr;
  memcpy(out, json.c_str(), json.size() + 1);
  return out;
}

extern "C" char* dc_core_recent_domains(void) {
  std::lock_guard<std::mutex> lock(g_mu);
  std::string json = g_engine != nullptr ? g_engine->recentDomainsJson() : "[]";
  char* out = (char*)malloc(json.size() + 1);
  if (out == nullptr) return nullptr;
  memcpy(out, json.c_str(), json.size() + 1);
  return out;
}

extern "C" char* dc_core_status(void) {
  std::lock_guard<std::mutex> lock(g_mu);
  dc::Status st;
  if (g_engine != nullptr) {
    st = g_engine->status();
  } else if (!g_lastError.empty()) {
    st.err = g_lastError;
  }
  std::string json = "{\"running\":" + std::string(st.running ? "true" : "false") +
                     ",\"err\":\"" + jsonEscape(st.err) +
                     "\",\"tcpActive\":" + std::to_string(st.tcpActive) +
                     ",\"udpActive\":" + std::to_string(st.udpActive) +
                     ",\"bytesUp\":" + std::to_string(st.bytesUp) +
                     ",\"bytesDown\":" + std::to_string(st.bytesDown) +
                     ",\"packetsIn\":" + std::to_string(st.packetsIn) +
                     ",\"packetsDropped\":" + std::to_string(st.packetsDropped) +
                     ",\"uptimeMs\":" + std::to_string(st.uptimeMs) +
                     ",\"split\":" + std::string(st.split ? "true" : "false") +
                     ",\"server\":\"" + jsonEscape(g_engine != nullptr ? g_engine->currentServer() : "") +
                     "\"}";
  char* out = (char*)malloc(json.size() + 1);
  if (out == nullptr) return nullptr;
  memcpy(out, json.c_str(), json.size() + 1);
  return out;
}

extern "C" int dc_core_is_proxy_domain(const char* domain) {
  if (domain == nullptr || domain[0] == '\0') return 0;
  std::string d(domain);
  // pacIsProxyDomain 全局状态（内置 GFWList + 自定义 + 下载 PAC），无需 engine。
  return dc::pacIsProxyDomain(d) ? 1 : 0;
}

extern "C" int dc_core_notify_network_changed(void) {
  std::lock_guard<std::mutex> lock(g_mu);
  if (g_engine != nullptr) {
    g_engine->notifyNetworkChanged();
  }
  return 0;
}

extern "C" void dc_core_free(void* p) {
  free(p);
}
