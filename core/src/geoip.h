#pragma once

#include <cstddef>
#include <cstdint>

namespace dc {

// 初始化国内 IP 前缀表（内部使用 std::once_flag，可重复调用）。
void geoipInit();

// 判断 IPv4 地址是否属于国内网段。未初始化时先初始化。
bool geoipIsCN(uint32_t ip);

// 返回已加载的前缀数量（诊断用）。
size_t geoipCount();

}  // namespace dc
