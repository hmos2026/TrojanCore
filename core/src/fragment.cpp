#include "fragment.h"

namespace dc {

FragmentReassembler::Session* FragmentReassembler::findSession(const ParsedIp& ip,
                                                               int64_t nowMs) {
  for (auto& s : sessions_) {
    if (s.src == ip.src && s.dst == ip.dst && s.id == ip.fragId && s.proto == ip.proto) {
      return &s;
    }
  }
  // 非分片首包也进这里（引擎只在分片时调用）；IPv6 的 fragId 是 32 位。
  if (sessions_.size() >= kMaxSessions) {
    // 满员：淘汰最早开始的会话。
    size_t oldest = 0;
    for (size_t i = 1; i < sessions_.size(); i++) {
      if (sessions_[i].firstMs < sessions_[oldest].firstMs) oldest = i;
    }
    sessions_.erase(sessions_.begin() + (long)oldest);
  }
  Session s;
  s.src = ip.src;
  s.dst = ip.dst;
  s.id = ip.fragId;
  s.proto = ip.proto;
  s.firstMs = nowMs;
  sessions_.push_back(std::move(s));
  return &sessions_.back();
}

void FragmentReassembler::mergeBlock(Session& s, uint32_t off, const uint8_t* data,
                                     size_t len) {
  if (len == 0) return;
  if (s.buffered + len > kMaxBuffered) return;  // 超限：丢弃本片（会话保留等其它片）
  uint32_t end = off + (uint32_t)len;

  // RFC 815：已存数据优先。把新片切成未被覆盖的子区间（"pieces"），
  // 扫描期间只收集不修改 map，避免插入使迭代器失效。
  struct Piece {
    uint32_t off;
    uint32_t idx;  // 在 data 中的游标
    uint32_t len;
  };
  std::vector<Piece> pieces;
  uint32_t cur = off;
  size_t idx = 0;
  for (auto& kv : s.blocks) {
    uint32_t bEnd = kv.second.off + (uint32_t)kv.second.data.size();
    if (kv.second.off >= end) break;
    if (bEnd <= cur) continue;  // 块整体在 cur 之前
    if (kv.second.off > cur) {
      // 间隙 [cur, kv.off) 未被覆盖 → 保留新片这部分。
      pieces.push_back({cur, (uint32_t)idx, kv.second.off - cur});
      idx += kv.second.off - cur;
      cur = kv.second.off;
    }
    // 跳过 [cur, min(bEnd, end)) 已覆盖区间（已存数据优先）。
    uint32_t skip = (bEnd < end ? bEnd : end) - cur;
    idx += skip;
    cur += skip;
  }
  if (cur < end) {
    pieces.push_back({cur, (uint32_t)idx, end - cur});
  }
  for (auto& p : pieces) {
    s.blocks[p.off] = Block{p.off,
                            std::vector<uint8_t>(data + p.idx, data + p.idx + p.len)};
  }
  s.buffered = 0;
  for (auto& kv : s.blocks) s.buffered += kv.second.data.size();
}

bool FragmentReassembler::tryComplete(Session& s, std::vector<uint8_t>& out) {
  if (!s.endSeen) return false;
  auto it = s.blocks.begin();
  if (it == s.blocks.end() || it->second.off != 0) return false;
  uint32_t covered = 0;
  for (; it != s.blocks.end(); ++it) {
    if (it->second.off > covered) return false;  // 有洞
    covered = it->second.off + (uint32_t)it->second.data.size();
    if (covered >= s.totalLen) break;
  }
  if (covered < s.totalLen) return false;
  out.clear();
  out.reserve(s.totalLen);
  for (auto& kv : s.blocks) {
    if (kv.second.off >= s.totalLen) break;
    out.insert(out.end(), kv.second.data.begin(), kv.second.data.end());
  }
  out.resize(s.totalLen);
  return true;
}

bool FragmentReassembler::feed(const ParsedIp& ip, const uint8_t* payload,
                               size_t payloadLen, std::vector<uint8_t>& out,
                               int64_t nowMs) {
  Session* s = findSession(ip, nowMs);
  // 末片（MF=0）固定总长：首个末片定了就不可后移（防畸形包）。
  if (!ip.moreFrags) {
    uint32_t end = (uint32_t)ip.fragOffset + (uint32_t)payloadLen;
    if (s->endSeen) {
      if (end > s->totalLen) return false;
    } else {
      s->endSeen = true;
      s->totalLen = end;
    }
  }
  mergeBlock(*s, ip.fragOffset, payload, payloadLen);
  if (!tryComplete(*s, out)) return false;
  for (size_t i = 0; i < sessions_.size(); i++) {
    if (&sessions_[i] == s) {
      sessions_.erase(sessions_.begin() + (long)i);
      break;
    }
  }
  return true;
}

void FragmentReassembler::reap(int64_t nowMs) {
  for (size_t i = 0; i < sessions_.size();) {
    if (nowMs - sessions_[i].firstMs > kReapMs) {
      sessions_.erase(sessions_.begin() + (long)i);
    } else {
      i++;
    }
  }
}

void FragmentReassembler::reset() { sessions_.clear(); }

}  // namespace dc
