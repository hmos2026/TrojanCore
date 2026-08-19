#pragma once

#include <string>

namespace dc {

// 初始化内置 PAC 代理域名表（内部 once）。
void pacInit();

// 判断域名是否命中 PAC 代理列表。运行时自定义规则优先级：
//   自定义直连 > 自定义代理 > 下载 PAC > 内置 PAC。
bool pacIsProxyDomain(const std::string& domain);

// 运行时配置：
//   enabled=0 时 PAC 判断关闭（回退到 GeoIP 分流）。
//   customProxy / customDirect 为换行分隔的域名列表。
//   downloadedPac 为最新下载的 gfwlist.pac 原文，可为空。
void pacConfigure(bool enabled, const std::string& customProxy,
                  const std::string& customDirect,
                  const std::string& downloadedPac);

// 解析 petronny/gfwlist2pac 格式的 PAC 原文，返回 {"count":N,"domains":[...]}
// 供 UI 显示和管理。解析失败返回 {"error":"..."}。
std::string pacParseTextToJson(const std::string& pacText);

// 当前生效的代理域名总数（内置 + 下载 + 自定义，去重后）。
size_t pacDomainCount();

}  // namespace dc
