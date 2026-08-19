#pragma once

#include <cstddef>
#include <cstdint>
#include <string>

namespace dc {

// 从 TLS ClientHello 首个 record 提取 SNI（server_name 扩展）。
// 纯字节解析，不依赖 TLS 库；支持 TLS1.0 ~ 1.3。
// 返回空串表示未识别：非 TLS、数据不完整、或握手无 SNI。
std::string sniffTlsSni(const uint8_t* data, size_t len);

}  // namespace dc
