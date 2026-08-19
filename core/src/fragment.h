#pragma once

#include <cstdint>
#include <map>
#include <vector>

#include "packet.h"

namespace dc {

// IPv4 分片重组（RFC 815）：
// 同一 (src, dst, proto, id) 的分片聚合成一个会话，按偏移存放，
// 首片（offset 0）与末片（MF=0）都到齐且 [0, totalLen) 连续后，
// 一次性输出完整 IP 载荷（L4 头 + 数据）。重叠/重复分片按 RFC 815
// 修剪（已存数据优先）。超时 30s 回收，会话数与缓冲总量有上限，
// 防恶意分片风暴耗尽内存。
class FragmentReassembler {
 public:
  // 喂入一个分片。重组完成返回 true 且 out 为完整 IP 载荷；
  // 尚未完整返回 false（分片已被缓存）。nowMs 为 steady 毫秒
  // （会话超时判据，与 reap 使用同一时钟）。
  bool feed(const ParsedIp& ip, const uint8_t* payload, size_t payloadLen,
            std::vector<uint8_t>& out, int64_t nowMs);
  // 超时回收（引擎 runLoop 周期调用）。
  void reap(int64_t nowMs);
  void reset();

 private:
  struct Block {
    uint32_t off;
    std::vector<uint8_t> data;
  };
  struct Session {
    Addr src;
    Addr dst;
    uint32_t id = 0;
    uint8_t proto = 0;
    int64_t firstMs = 0;
    uint32_t totalLen = 0;  // 末片（MF=0）确定
    bool endSeen = false;
    size_t buffered = 0;
    std::map<uint32_t, Block> blocks;  // 升序，无重叠
  };

  Session* findSession(const ParsedIp& ip, int64_t nowMs);
  void mergeBlock(Session& s, uint32_t off, const uint8_t* data, size_t len);
  bool tryComplete(Session& s, std::vector<uint8_t>& out);

  std::vector<Session> sessions_;
  static constexpr size_t kMaxSessions = 64;
  static constexpr size_t kMaxBuffered = 512 * 1024;  // 单会话上限
  static constexpr int64_t kReapMs = 30000;
};

}  // namespace dc
