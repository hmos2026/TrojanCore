#pragma once

#ifdef __cplusplus
extern "C" {
#endif

// 启动代理内核。tunFd 由 ArkTS 侧 VpnConnection.create() 提供。
// 返回 0 成功，非 0 失败。
int dc_core_start(const char* serverAddr, const char* password, const char* certPem,
                  int mtu, int split, int tunFd);

int dc_core_stop(void);

// PAC 运行时配置（在 start 之前调用生效）。
int dc_core_configure_pac(int enabled, const char* customProxy,
                          const char* customDirect, const char* downloadedPac);

// 解析 PAC 原文，返回 JSON 字符串（需 dc_core_free 释放）。
char* dc_core_parse_pac(const char* pacText);

// 配置 UDP 快通道（VPS UDP 中继）。
int dc_core_configure_udp_relay(int enabled, const char* serverAddr, const char* token);

// 配置 kill switch：服务器不可用时，本应走隧道的流量直接丢弃。
int dc_core_set_kill_switch(int enabled);

// 配置备用服务器列表（JSON 数组 ["host:port", ...]，首项为初始服务器）。
int dc_core_configure_servers(const char* listJson);

// 返回状态 JSON 字符串，调用方需用 dc_core_free 释放。
char* dc_core_status(void);

// 返回连接失败列表 JSON，调用方需用 dc_core_free 释放。
char* dc_core_failed_list(void);

// 返回最近访问域名 JSON，调用方需用 dc_core_free 释放。
char* dc_core_recent_domains(void);

// 查询域名是否走代理（PAC 命中）。返回 1 走代理，0 直连。不依赖 VPN 状态。
int dc_core_is_proxy_domain(const char* domain);

// 网络变化通知：重置隧道健康度并立即探测（网络恢复后无需等保活周期）。
int dc_core_notify_network_changed(void);
void dc_core_free(void* p);

#ifdef __cplusplus
}
#endif
