/*
 * NAPI 桥：把原生代理内核暴露给 ArkTS。
 *
 * 导出：
 *   start(serverAddr, password, certPem, mtu, tunFd): number
 *   stop(): number
 *   status(): string
 */
#include <string>

#define LOG_DOMAIN 0x0000
#define LOG_TAG "DshCore"
#include "hilog/log.h"
#include "napi/native_api.h"

#include "core_api.h"

namespace {

std::string GetString(napi_env env, napi_value value) {
  size_t len = 0;
  if (napi_get_value_string_utf8(env, value, nullptr, 0, &len) != napi_ok) {
    return "";
  }
  std::string out(len, '\0');
  napi_get_value_string_utf8(env, value, out.data(), len + 1, &len);
  return out;
}

napi_value Start(napi_env env, napi_callback_info info) {
  size_t argc = 6;
  napi_value argv[6] = {nullptr};
  napi_get_cb_info(env, info, &argc, argv, nullptr, nullptr);
  if (argc < 6) {
    napi_value ret;
    napi_create_int32(env, -1, &ret);
    return ret;
  }

  std::string serverAddr = GetString(env, argv[0]);
  std::string password = GetString(env, argv[1]);
  std::string certPem = GetString(env, argv[2]);
  int32_t mtu = 0;
  napi_get_value_int32(env, argv[3], &mtu);
  int32_t split = 0;
  napi_get_value_int32(env, argv[4], &split);
  int32_t tunFd = -1;
  napi_get_value_int32(env, argv[5], &tunFd);

  int rc = dc_core_start(serverAddr.c_str(), password.c_str(), certPem.c_str(),
                         mtu, split, tunFd);
  if (rc != 0) {
    OH_LOG_ERROR(LOG_APP, "%{public}s: start failed rc=%{public}d", LOG_TAG, rc);
  }
  napi_value ret;
  napi_create_int32(env, rc, &ret);
  return ret;
}

napi_value Stop(napi_env env, napi_callback_info /*info*/) {
  dc_core_stop();
  napi_value ret;
  napi_create_int32(env, 0, &ret);
  return ret;
}

napi_value RecentDomains(napi_env env, napi_callback_info /*info*/) {
  char* json = dc_core_recent_domains();
  napi_value ret;
  if (json == nullptr) {
    napi_create_string_utf8(env, "[]", 2, &ret);
    return ret;
  }
  napi_create_string_utf8(env, json, NAPI_AUTO_LENGTH, &ret);
  dc_core_free(json);
  return ret;
}

napi_value ConfigureUdpRelay(napi_env env, napi_callback_info info) {
  size_t argc = 3;
  napi_value argv[3] = {nullptr};
  napi_get_cb_info(env, info, &argc, argv, nullptr, nullptr);
  if (argc < 3) {
    napi_value ret;
    napi_create_int32(env, -1, &ret);
    return ret;
  }
  int32_t enabled = 0;
  napi_get_value_int32(env, argv[0], &enabled);
  std::string addr = GetString(env, argv[1]);
  std::string token = GetString(env, argv[2]);
  int rc = dc_core_configure_udp_relay(enabled, addr.c_str(), token.c_str());
  napi_value ret;
  napi_create_int32(env, rc, &ret);
  return ret;
}

napi_value FailedList(napi_env env, napi_callback_info /*info*/) {
  char* json = dc_core_failed_list();
  napi_value ret;
  if (json == nullptr) {
    napi_create_string_utf8(env, "[]", 2, &ret);
    return ret;
  }
  napi_create_string_utf8(env, json, NAPI_AUTO_LENGTH, &ret);
  dc_core_free(json);
  return ret;
}

napi_value SetKillSwitch(napi_env env, napi_callback_info info) {
  size_t argc = 1;
  napi_value argv[1] = {nullptr};
  napi_get_cb_info(env, info, &argc, argv, nullptr, nullptr);
  if (argc < 1) {
    napi_value ret;
    napi_create_int32(env, -1, &ret);
    return ret;
  }
  int32_t enabled = 0;
  napi_get_value_int32(env, argv[0], &enabled);
  int rc = dc_core_set_kill_switch(enabled);
  napi_value ret;
  napi_create_int32(env, rc, &ret);
  return ret;
}

napi_value ConfigurePac(napi_env env, napi_callback_info info) {
  size_t argc = 4;
  napi_value argv[4] = {nullptr};
  napi_get_cb_info(env, info, &argc, argv, nullptr, nullptr);
  if (argc < 4) {
    napi_value ret;
    napi_create_int32(env, -1, &ret);
    return ret;
  }
  int32_t enabled = 0;
  napi_get_value_int32(env, argv[0], &enabled);
  std::string customProxy = GetString(env, argv[1]);
  std::string customDirect = GetString(env, argv[2]);
  std::string downloadedPac = GetString(env, argv[3]);
  int rc = dc_core_configure_pac(enabled, customProxy.c_str(), customDirect.c_str(),
                                 downloadedPac.c_str());
  napi_value ret;
  napi_create_int32(env, rc, &ret);
  return ret;
}

napi_value ParsePac(napi_env env, napi_callback_info info) {
  size_t argc = 1;
  napi_value argv[1] = {nullptr};
  napi_get_cb_info(env, info, &argc, argv, nullptr, nullptr);
  napi_value ret;
  if (argc < 1) {
    napi_create_string_utf8(env, "{\"error\":\"missing pac text\"}", NAPI_AUTO_LENGTH, &ret);
    return ret;
  }
  std::string text = GetString(env, argv[0]);
  char* json = dc_core_parse_pac(text.c_str());
  if (json == nullptr) {
    napi_create_string_utf8(env, "{\"error\":\"out of memory\"}", NAPI_AUTO_LENGTH, &ret);
    return ret;
  }
  napi_create_string_utf8(env, json, NAPI_AUTO_LENGTH, &ret);
  dc_core_free(json);
  return ret;
}

napi_value ConfigureServers(napi_env env, napi_callback_info info) {
  size_t argc = 1;
  napi_value argv[1] = {nullptr};
  napi_get_cb_info(env, info, &argc, argv, nullptr, nullptr);
  if (argc < 1) {
    napi_value ret;
    napi_create_int32(env, -1, &ret);
    return ret;
  }
  std::string listJson = GetString(env, argv[0]);
  int rc = dc_core_configure_servers(listJson.c_str());
  napi_value ret;
  napi_create_int32(env, rc, &ret);
  return ret;
}

napi_value NotifyNetworkChanged(napi_env env, napi_callback_info /*info*/) {
  dc_core_notify_network_changed();
  napi_value ret;
  napi_create_int32(env, 0, &ret);
  return ret;
}

napi_value IsProxyDomain(napi_env env, napi_callback_info info) {
  size_t argc = 1;
  napi_value argv[1] = {nullptr};
  napi_get_cb_info(env, info, &argc, argv, nullptr, nullptr);
  int rc = 0;
  if (argc >= 1) {
    std::string domain = GetString(env, argv[0]);
    rc = dc_core_is_proxy_domain(domain.c_str());
  }
  napi_value ret;
  napi_create_int32(env, rc, &ret);
  return ret;
}

napi_value Status(napi_env env, napi_callback_info /*info*/) {
  char* json = dc_core_status();
  napi_value ret;
  if (json == nullptr) {
    napi_create_string_utf8(env, "{}", 2, &ret);
    return ret;
  }
  napi_create_string_utf8(env, json, NAPI_AUTO_LENGTH, &ret);
  dc_core_free(json);
  return ret;
}

napi_value Init(napi_env env, napi_value exports) {
  napi_property_descriptor desc[] = {
      {"start", nullptr, Start, nullptr, nullptr, nullptr, napi_default, nullptr},
      {"stop", nullptr, Stop, nullptr, nullptr, nullptr, napi_default, nullptr},
      {"status", nullptr, Status, nullptr, nullptr, nullptr, napi_default, nullptr},
      {"configurePac", nullptr, ConfigurePac, nullptr, nullptr, nullptr, napi_default, nullptr},
      {"parsePac", nullptr, ParsePac, nullptr, nullptr, nullptr, napi_default, nullptr},
      {"failedList", nullptr, FailedList, nullptr, nullptr, nullptr, napi_default, nullptr},
      {"configureUdpRelay", nullptr, ConfigureUdpRelay, nullptr, nullptr, nullptr, napi_default, nullptr},
      {"recentDomains", nullptr, RecentDomains, nullptr, nullptr, nullptr, napi_default, nullptr},
      {"setKillSwitch", nullptr, SetKillSwitch, nullptr, nullptr, nullptr, napi_default, nullptr},
      {"configureServers", nullptr, ConfigureServers, nullptr, nullptr, nullptr, napi_default, nullptr},
      {"isProxyDomain", nullptr, IsProxyDomain, nullptr, nullptr, nullptr, napi_default, nullptr},
      {"notifyNetworkChanged", nullptr, NotifyNetworkChanged, nullptr, nullptr, nullptr, napi_default, nullptr},
  };
  napi_define_properties(env, exports, 12, desc);
  return exports;
}

}  // namespace

NAPI_MODULE(core, Init)
