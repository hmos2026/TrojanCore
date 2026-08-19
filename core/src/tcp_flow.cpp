#include "tcp_flow.h"

#include <unistd.h>

#include <poll.h>

#include <algorithm>
#include <chrono>
#include <ctime>
#include <memory>
#include <string>

#include "direct_stream.h"
#include "engine.h"
#include "pac.h"

namespace dc {

static uint32_t makeIsn(const Addr& clientIp, uint16_t clientPort) {
  auto now = (uint64_t)time(nullptr);
  uint64_t x = now ^ clientPort;
  for (int i = 0; i < 16; i++) x = x * 31 + clientIp.bytes[i];
  return (uint32_t)(x & 0x7fffffffU) + 1;
}

TcpFlow::TcpFlow(Engine* engine, const Addr& clientIp, uint16_t clientPort,
                 const Addr& dstIp, uint16_t dstPort)
    : engine_(engine),
      clientIp_(clientIp),
      clientPort_(clientPort),
      dstIp_(dstIp),
      dstPort_(dstPort),
      mss_((uint16_t)(engine->mtu() > 80 ? engine->mtu() - 40 : 1360)) {}

TcpFlow::~TcpFlow() {
  close();
}

void TcpFlow::handleSegment(const uint8_t* tcpData, size_t len) {
  TcpSegment seg;
  if (!parseTcp(tcpData, len, seg)) return;

  std::unique_lock<std::mutex> lock(mu_);
  if (closed_) return;

  if ((seg.flags & kFlagRST) != 0) {
    closed_ = true;
    lock.unlock();
    if (stream_) stream_->close();
    removeSelf();
    return;
  }

  if (!synSeen_) {
    if ((seg.flags & kFlagSYN) == 0) return;
    synSeen_ = true;
    parseSynOptions(seg);
    localAck_ = seg.seq + 1;
    localSeq_ = makeIsn(clientIp_, clientPort_);
    lock.unlock();
    startWorker();
    return;
  }

  // 客户端重发 SYN（首包丢失）：已建立则补发 SYN-ACK，未建立则由
  // worker 连接完成后补发。避免握手卡死到客户端 3 次重试（约 9s）。
  if ((seg.flags & kFlagSYN) != 0) {
    if (!established_) return;
    resendSynAckLocked();
    return;
  }

  uint32_t ack = seg.ack;
  uint16_t winField = seg.window;
  std::vector<TcpOptions::SackBlock> sacked;
  {
    TcpOptions opts;
    parseTcpOptions(seg.options, seg.optionsLen, opts);
    sacked = opts.sackBlocks;
  }

  if ((seg.flags & kFlagFIN) != 0) {
    if (seg.seq == localAck_) {
      localAck_++;
      sendAckLocked();
      remoteWriteClosed_ = true;
      lock.unlock();
      handleAck(ack, winField, sacked);
      if (stream_) stream_->closeWrite();
      return;
    }
    if (seg.seq == localAck_ - 1) {  // 重传 FIN：补 ACK（序号已含 FIN）
      sendAckLocked();
      lock.unlock();
      handleAck(ack, winField, sacked);
      return;
    }
  }

  if (seg.payloadLen > 0) {
    if (seg.seq == localAck_) {
      // 按序数据：累积确认 + 顺带投递紧邻的乱序缓冲
      localAck_ += (uint32_t)seg.payloadLen;
      std::vector<uint8_t> deliver(seg.payload, seg.payload + seg.payloadLen);
      while (true) {
        auto it = ooo_.find(localAck_);
        if (it == ooo_.end()) break;
        deliver.insert(deliver.end(), it->second.data.begin(), it->second.data.end());
        localAck_ += (uint32_t)it->second.data.size();
        oooBytes_ -= it->second.data.size();
        ooo_.erase(it);
      }
      if (engine_->hasLog()) {
        engine_->log("tcp rx seq=" + std::to_string(seg.seq) +
                     " len=" + std::to_string(deliver.size()) +
                     " ack=" + std::to_string(localAck_));
      }
      sendAckLocked();
      engine_->addBytesUp(deliver.size());  // 客户端数据 → 远端 = 上传
      lock.unlock();
      handleAck(ack, winField, sacked);
      sendToRemote(deliver.data(), deliver.size());
      return;
    }
    if ((int32_t)(seg.seq - localAck_) > 0) {
      bufferOoo(seg);  // 乱序：缓冲 + SACK 上报（丢包重传的提前量）
    } else {
      sendAckLocked();  // 已确认数据的重传：补 ACK（不重复投递）
      lock.unlock();
      handleAck(ack, winField, sacked);
      return;
    }
    sendAckLocked();  // 含 SACK 块
    lock.unlock();
    handleAck(ack, winField, sacked);
    return;
  }

  // 纯 ACK / 窗口更新
  lock.unlock();
  handleAck(ack, winField, sacked);
}

void TcpFlow::startWorker() {
  if (workerStarted_) return;
  workerStarted_ = true;
  {
    std::lock_guard<std::mutex> lock(sendMu_);
    lastAck_ = localSeq_;  // SYN 占用一个序号：发送侧基准从 SYN 起算
  }
  worker_ = std::thread([this] { workerMain(); });
}

void TcpFlow::workerMain() {
  // 线程创建到调度有延迟：流可能已结束、对象已进入析构（close() 在
  // join 等待本线程退出，期间对象内存仍有效）。weak 已过期时直接退出，
  // 否则 shared_from_this 抛 bad_weak_ptr → 未捕获 → terminate（实测）。
  std::shared_ptr<TcpFlow> self;
  try {
    self = shared_from_this();
  } catch (const std::bad_weak_ptr&) {
    return;
  }

  std::string err;
  std::unique_ptr<ByteStream> stream;
  if (engine_->useDirect(dstIp_)) {
    auto direct = std::make_unique<DirectTcpStream>();
    if (direct->connect(addrToString(dstIp_), dstPort_, err)) {
      stream = std::move(direct);
    }
  } else if (engine_->tunnelBlocked()) {
    err = "kill switch: tunnel down";
  } else {
    stream = engine_->trojanClient()->openTcp(addrToString(dstIp_), dstPort_, err);
  }
  {
    std::lock_guard<std::mutex> lock(mu_);
    if (closed_) return;
    if (!stream) {
      closed_ = true;
    } else {
      stream_ = std::move(stream);
      established_ = true;
    }
  }

  if (!established_) {
    engine_->log("tcp connect failed " + addrToString(dstIp_) + ":" +
                 std::to_string(dstPort_) + " " + err);
    engine_->recordFailed(dstIp_, dstPort_);
    {
      std::lock_guard<std::mutex> lock(mu_);
      sendSegmentLocked(kFlagRST | kFlagACK, nullptr, 0, false);
    }
    removeSelf();
    return;
  }

  sendSynAck();
  engine_->log("tcp flow up " + addrToString(dstIp_) + ":" + std::to_string(dstPort_) +
               (engine_->useDirect(dstIp_) ? " direct" : " tunnel"));

  // 连接阶段完成：注册远端 fd 到引擎 epoll（数据面从此由引擎单线程
  // 驱动，worker 线程退出 —— 不再每流常驻 2 个线程）。
  // pending_ 中的建连前数据转入 writeBuf_ 由引擎 flush。
  {
    std::lock_guard<std::mutex> lock(sendMu_);
    if (closed_) return;
    while (!pending_.empty()) {
      writeBuf_.emplace_back(std::move(pending_.front()));
      pending_.pop_front();
    }
    int f = stream_->fd();
    if (f < 0) {
      closed_ = true;
    } else {
      engine_->registerTcpFd(f, self);
      fdRegistered_ = true;
    }
  }
  if (closed_) {
    {
      std::lock_guard<std::mutex> ml(mu_);
      sendSegmentLocked(kFlagRST | kFlagACK, nullptr, 0, false);
    }
    removeSelf();
    return;
  }
  // 注册后立即 flush 一次（EPOLLOUT 未就绪时由 onRemoteWritable 接力）。
  onRemoteWritable();
}

uint16_t TcpFlow::winField() const {
  // 缩放仅在双方 SYN 协商后才生效；客户端用我们的缩放值解析窗口字段。
  uint32_t shift = clientWsShift_ > 0 ? kOurWsShift : 0;
  uint32_t w = kOurWinBytes >> shift;
  return (uint16_t)std::min<uint32_t>(w, 65535);
}

void TcpFlow::sendAckLocked() {
  // 乱序缓冲存在时携带 SACK 块（仅对端支持 SACK 时）。
  std::vector<uint8_t> opts;
  if (sackPeer_ && !ooo_.empty()) {
    std::vector<TcpOptions::SackBlock> blocks;
    for (auto& kv : ooo_) {
      if (blocks.size() >= 4) break;
      blocks.push_back({kv.first, kv.first + (uint32_t)kv.second.data.size()});
    }
    opts = buildSackOption(blocks);
  }
  engine_->sendTcpSegment(dstIp_, clientIp_, dstPort_, clientPort_,
                          localSeq_, localAck_, kFlagACK, winField(), opts, nullptr, 0);
}

bool TcpFlow::sendSegmentLocked(uint8_t flags, const uint8_t* payload,
                                size_t payloadLen, bool /*psh*/) {
  // RST 例外：重传耗尽/队列溢出时先置 closed_ 再发 RST 通知客户端，
  // 若 RST 也被 closed_ 挡掉，客户端要等自身超时（~1min）才感知失败。
  if (closed_ && (flags & kFlagRST) == 0) return false;
  engine_->sendTcpSegment(dstIp_, clientIp_, dstPort_, clientPort_,
                          localSeq_, localAck_, flags, winField(), {}, payload, payloadLen);
  if ((flags & kFlagSYN) != 0 || (flags & kFlagFIN) != 0) {
    localSeq_++;
  } else if (payload != nullptr && payloadLen > 0) {
    localSeq_ += (uint32_t)payloadLen;
  }
  return true;
}

void TcpFlow::sendSynAck() {
  std::lock_guard<std::mutex> lock(mu_);
  if (closed_ || !established_) return;
  auto opts = buildSynOptions(mss_, clientWsShift_ > 0 ? kOurWsShift : 0, sackPeer_);
  engine_->sendTcpSegment(dstIp_, clientIp_, dstPort_, clientPort_,
                          localSeq_, localAck_, kFlagSYN | kFlagACK, winField(),
                          opts, nullptr, 0);
  localSeq_++;
}

void TcpFlow::resendSynAckLocked() {
  // 重发 SYN-ACK：序号用回 ISN（localSeq_ 可能已因数据前进）。
  auto opts = buildSynOptions(mss_, clientWsShift_ > 0 ? kOurWsShift : 0, sackPeer_);
  engine_->sendTcpSegment(dstIp_, clientIp_, dstPort_, clientPort_,
                          localSeq_ - 1, localAck_, kFlagSYN | kFlagACK, winField(),
                          opts, nullptr, 0);
}

void TcpFlow::sendFin() {
  std::lock_guard<std::mutex> lock(mu_);
  if (closed_) return;
  engine_->sendTcpSegment(dstIp_, clientIp_, dstPort_, clientPort_,
                          localSeq_, localAck_, kFlagFIN | kFlagACK, 65535,
                          {}, nullptr, 0);
  localSeq_++;
}

void TcpFlow::sendToRemote(const uint8_t* data, size_t len) {
  std::lock_guard<std::mutex> lock(sendMu_);
  {
    std::lock_guard<std::mutex> ml(mu_);
    if (closed_ || remoteWriteClosed_) return;
  }
  if (!established_ || !stream_) {
    // 上限调高到 1024 段并记录告警：worker 建立连接前的突发数据
    // 不应静默丢弃（浏览器 TCP Fast Open 场景偶发首屏丢包）。
    if (pending_.size() < 1024) {
      pending_.emplace_back(data, data + len);
    } else {
      engine_->log("tcp pending overflow, drop " + std::to_string(len) + "B");
    }
    return;
  }
  // 首包（客户端 ClientHello）做 SNI 嗅探；命中 PAC 域名时换流走隧道。
  std::string err;
  if (!sniffed_) {
    sniffed_ = true;
    std::string sni = stream_->sniffedSni();
    if (!sni.empty() && pacIsProxyDomain(sni)) {
      maybeSwitchToTunnel(data, len, err);
      return;
    }
  }
  // 非阻塞写：入缓冲 + 尽力 flush；背压（kWantWrite）时引擎注册
  // EPOLLOUT，onRemoteWritable 接力 —— 引擎线程永不阻塞。
  if (writeBuf_.size() < 1024) {
    writeBuf_.emplace_back(data, data + len);
  } else {
    engine_->log("tcp write buffer overflow, drop " + std::to_string(len) + "B");
  }
  tryFlushWriteLocked();
}

void TcpFlow::tryFlushWriteLocked() {
  // 调用方必须已持 sendMu_（sendToRemote/onRemoteWritable 进入）。
  while (!writeBuf_.empty()) {
    if (!established_ || !stream_) return;
    auto& p = writeBuf_.front();
    int n = stream_->write(p.data(), p.size());
    if (n == kWantWrite || n == kWantRead) {
      if (fdRegistered_) engine_->wantWriteFd(stream_->fd(), n == kWantWrite);
      return;  // 等 EPOLLOUT/EPOLLIN 后 onRemoteWritable/onRemoteReadable 重试
    }
    if (n < 0) {
      engine_->log("tcp write failed, rst flow");
      std::unique_ptr<ByteStream> st;
      {
        std::lock_guard<std::mutex> ml(mu_);
        if (closed_) return;
        closed_ = true;
        sendSegmentLocked(kFlagRST | kFlagACK, nullptr, 0, false);
        st = std::move(stream_);
      }
      if (st) st->close();
      removeSelf();
      return;
    }
    if ((size_t)n < p.size()) {
      p.erase(p.begin(), p.begin() + (std::ptrdiff_t)n);  // 部分写入
      if (fdRegistered_) engine_->wantWriteFd(stream_->fd(), true);
      return;
    }
    writeBuf_.pop_front();
  }
}

void TcpFlow::onRemoteReadable() {
  // 引擎 epoll 线程：远端数据 → 按 MSS 切片入 blockedSend_（pump 按
  // 客户端窗口放行）。与旧 worker 读循环语义一致。
  uint8_t buf[65536];
  while (true) {
    ByteStream* cur;
    {
      std::lock_guard<std::mutex> lock(mu_);
      if (closed_) return;
      cur = stream_.get();
    }
    int n = cur->read(buf, sizeof(buf));
    if (n == kWantRead) return;
    if (n == kWantWrite) {
      engine_->wantWriteFd(stream_->fd(), true);
      return;
    }
    if (n <= 0) {
      // EOF / 错误：FIN 给手机侧，流随后清理。旧实现 sleep 2s 等 RTO
      // 定时器退出；新架构 RTO 在引擎 tick（无独立定时器线程），
      // 引擎线程绝不能 sleep（会卡住所有流的事件处理，实测第二条流
      // 的 SYN 排队等待超时）。
      if (engine_->hasLog()) {
        engine_->log("tcp remote eof");
      }
      sendFin();
      {
        std::lock_guard<std::mutex> lock(mu_);
        closed_ = true;
      }
      removeSelf();
      return;
    }
    engine_->addBytesDown((size_t)n);  // 远端数据 → 客户端 = 下载
    if (engine_->hasLog()) {
      engine_->log("tcp tx len=" + std::to_string(n));
    }
    size_t off = 0;
    while (off < (size_t)n) {
      size_t chunk = (size_t)n - off;
      if (chunk > mss_) chunk = mss_;
      {
        std::lock_guard<std::mutex> lock(sendMu_);
        if (closed_) return;
        if (blockedBytes_ + chunk > kMaxBlockedSend) {
          // 手机侧 ACK 慢（高延迟网络/播放器缓冲）：队列积压到上限。
          // **暂停从远端读取** —— TCP 背压自然传导到对端（CDN 停止
          // 发送），等手机窗口消化后恢复。不 RST：RST 会打断正常传输
          // （视频下载 5G 场景实测"5%→0%"反复重来，根因就是溢出 RST）。
          // 真死流（网络切换后半死）由 RTO（5s）终结，不会无限积压。
          engine_->log("tcp send queue full, pause read (" +
                       std::to_string(blockedBytes_) + "B blocked)");
          if (fdRegistered_) engine_->pauseReadFd(stream_->fd());
          readPaused_ = true;
          return;
        }
        blockedSend_.emplace_back(buf + off, buf + off + chunk);
        blockedBytes_ += chunk;
      }
      off += chunk;
    }
    {
      std::lock_guard<std::mutex> lock(sendMu_);
      if (!closed_) pumpSendLocked();
    }
  }
}

void TcpFlow::onRemoteWritable() {
  // 引擎 epoll 线程：写背压解除，继续 flush。
  std::lock_guard<std::mutex> lock(sendMu_);
  tryFlushWriteLocked();
}

int TcpFlow::fd() const {
  if (stream_ == nullptr) return -1;
  return stream_->fd();
}

void TcpFlow::maybeSwitchToTunnel(const uint8_t* data, size_t len, std::string&) {
  std::string sni = stream_->sniffedSni();
  if (sni.empty()) return;
  // kill switch：本应走隧道的流不允许继续直连，隧道不可用时直接掐断。
  if (engine_->tunnelBlocked()) {
    engine_->log("tcp sni " + sni + " blocked by kill switch");
    {
      std::lock_guard<std::mutex> ml(mu_);
      closed_ = true;
      sendSegmentLocked(kFlagRST | kFlagACK, nullptr, 0, false);
    }
    if (stream_) stream_->close();
    removeSelf();
    return;
  }
  // 当前数据先入 writeBuf_（保证换流后顺序发送）。调用方（sendToRemote）
  // 已持 sendMu_，此处不再加锁（非递归 mutex，重复 lock 会死锁）。
  if (writeBuf_.size() < 1024) {
    writeBuf_.emplace_back(data, data + len);
  } else {
    engine_->log("tcp write buffer overflow, drop " + std::to_string(len) + "B");
  }
  // 异步换流：openTcp 同步阻塞（TLS 握手可达秒级），不能在引擎线程
  // 执行。一次性线程 + shared_from_this 保活（流可能在此间被关闭）。
  std::shared_ptr<TcpFlow> self = shared_from_this();
  std::thread([self, sni]() {
    std::string serr;
    auto t = self->engine_->trojanClient()->openTcp(sni, self->dstPort_, serr);
    if (!t) {
      self->engine_->log("tcp sni " + sni + " switch failed, stay direct: " + serr);
      return;  // 数据仍在 writeBuf_，由直连流继续发送
    }
    {
      std::lock_guard<std::mutex> ml(self->mu_);
      if (self->closed_) {
        t->close();
        return;
      }
      self->stream_->close();  // 旧直连 fd 关闭，epoll 自动移除
      self->stream_ = std::move(t);
      self->flowGen_++;
    }
    self->engine_->log("tcp sni " + sni + " -> tunnel (ip was " +
                       addrToString(self->dstIp_) + ")");
    {
      std::lock_guard<std::mutex> lock(self->sendMu_);
      int f = self->stream_->fd();
      if (f >= 0) {
        self->engine_->registerTcpFd(f, self);
        self->fdRegistered_ = true;
      }
    }
    self->onRemoteWritable();  // flush writeBuf_
  }).detach();
}

// ---------------------------------------------------------------------------
// 窗口缩放 / SACK / 重传
// ---------------------------------------------------------------------------

static int64_t nowUs() {
  return std::chrono::duration_cast<std::chrono::microseconds>(
             std::chrono::steady_clock::now().time_since_epoch())
      .count();
}

void TcpFlow::parseSynOptions(const TcpSegment& seg) {
  TcpOptions opts;
  parseTcpOptions(seg.options, seg.optionsLen, opts);
  clientWsShift_ = opts.wsShift > 14 ? 0 : opts.wsShift;
  sackPeer_ = opts.sackPermitted;
}

void TcpFlow::bufferOoo(const TcpSegment& seg) {
  // 客户端数据乱序到达：缓冲并按 [left,right) 区间与既有块合并去重。
  // 仅 runLoop 线程访问（mu_ 保护）。块按 left 升序存于 map。
  uint32_t left = seg.seq;
  size_t len = seg.payloadLen;
  const uint8_t* p = seg.payload;
  uint32_t right = left + (uint32_t)len;
  auto it = ooo_.upper_bound(left);
  if (it != ooo_.begin()) {
    auto prev = std::prev(it);
    uint32_t prevRight = prev->first + (uint32_t)prev->second.data.size();
    if (prevRight >= right) return;  // 完全被覆盖：丢弃
    if (prevRight > left) {          // 前缀已覆盖：截短
      p += (prevRight - left);
      len -= (prevRight - left);
      left = prevRight;
    } else if (prevRight == left) {  // 邻接：并入前块（减少 SACK 块数）
      if (oooBytes_ + len > kMaxOooBytes) {
        engine_->log("tcp ooo overflow, drop " + std::to_string(len) + "B");
        return;
      }
      prev->second.data.insert(prev->second.data.end(), p, p + len);
      oooBytes_ += len;
      return;
    }
  }
  auto it2 = ooo_.lower_bound(left);
  if (it2 != ooo_.end() && left + len > it2->first) {
    len = it2->first - left;  // 与后块重叠：截短（后续部分已在缓冲中）
    if (len == 0) return;
  }
  if (oooBytes_ + len > kMaxOooBytes) {
    engine_->log("tcp ooo overflow, drop " + std::to_string(len) + "B");
    return;
  }
  ooo_.emplace(left, OooBlock{left, std::vector<uint8_t>(p, p + len)});
  oooBytes_ += len;
}

void TcpFlow::handleAck(uint32_t ack, uint16_t winField,
                        const std::vector<TcpOptions::SackBlock>& sacked) {
  std::lock_guard<std::mutex> lock(sendMu_);
  if (closed_) return;
  // 客户端通告窗口：按协商的缩放值还原为字节（0 窗口 = 停发）。
  uint32_t w = winField;
  if (clientWsShift_ > 0) w <<= clientWsShift_;
  clientWinBytes_ = w;
  int32_t advance = (int32_t)(ack - lastAck_);  // 回绕安全
  if (advance > 0) {
    // 释放已确认段（可能部分确认：截掉前缀）。
    while (!unacked_.empty()) {
      auto& s = unacked_.front();
      uint32_t segEnd = s.seq + (uint32_t)s.data.size();
      if ((int32_t)(ack - segEnd) >= 0) {
        unacked_.pop_front();
      } else if ((int32_t)(ack - s.seq) > 0) {
        uint32_t covered = ack - s.seq;
        s.seq = ack;
        s.data.erase(s.data.begin(), s.data.begin() + (std::ptrdiff_t)covered);
        break;
      } else {
        break;
      }
    }
    lastAck_ = ack;
    dupAckCount_ = 0;
    rtoUs_ = kRtoUs;
    lastSendUs_ = nowUs();
    pumpSendLocked();  // 窗口放行，发待发数据
  } else if (advance == 0 && !unacked_.empty()) {
    // 纯 dup-ACK（RFC 5681：携带数据的段不算 dup-ACK）
    dupAckCount_++;
    if (dupAckCount_ >= 3) maybeFastRetransmitLocked(sacked);
  }
}

void TcpFlow::pumpSendLocked() {
  // 按客户端窗口把 blockedSend_ 发出去；窗口为 0 或已满则停。
  // 队列从满（暂停读）消化到一半以下时恢复读（背压解除）。
  if (readPaused_ && blockedBytes_ <= kMaxBlockedSend * 3 / 4) {
    readPaused_ = false;
    if (fdRegistered_) engine_->resumeReadFd(stream_->fd());
  }
  while (!blockedSend_.empty()) {
    uint32_t seq, ack;
    {
      std::lock_guard<std::mutex> ml(mu_);
      if (closed_) return;
      seq = localSeq_;
      ack = localAck_;
    }
    uint32_t inFlight = seq - lastAck_;
    if (clientWinBytes_ == 0 || inFlight >= clientWinBytes_) return;
    size_t chunk = blockedSend_.front().size();
    uint32_t room = clientWinBytes_ - inFlight;
    if (chunk > room) chunk = room;
    if (chunk > mss_) chunk = mss_;
    auto& front = blockedSend_.front();
    std::vector<uint8_t> segData(front.begin(), front.begin() + (std::ptrdiff_t)chunk);
    if (chunk == front.size()) {
      blockedBytes_ -= front.size();
      blockedSend_.pop_front();
    } else {
      blockedBytes_ -= chunk;
      front.erase(front.begin(), front.begin() + (std::ptrdiff_t)chunk);
    }
    {
      std::lock_guard<std::mutex> ml(mu_);
      if (closed_) return;
      seq = localSeq_;
      ack = localAck_;
      localSeq_ += (uint32_t)chunk;
    }
    if (engine_->hasLog()) {
      engine_->log("tcp tx seq=" + std::to_string(seq) + " len=" + std::to_string(chunk));
    }
    engine_->sendTcpSegment(dstIp_, clientIp_, dstPort_, clientPort_, seq, ack,
                            kFlagACK | kFlagPSH, winField(), {}, segData.data(),
                            segData.size());
    unacked_.push_back({seq, std::move(segData), nowUs(), 0});
    lastSendUs_ = nowUs();
  }
}

void TcpFlow::maybeFastRetransmitLocked(const std::vector<TcpOptions::SackBlock>& sacked) {
  int64_t now = nowUs();
  if (now - lastRetransUs_ < 200 * 1000) return;  // 防连发
  // 缺失起点：客户端 SACK 覆盖的连续前缀跳过，只重传第一个洞。
  uint32_t start = lastAck_;
  for (auto& blk : sacked) {
    if (blk.left == start) {
      start = blk.right;
    } else {
      break;
    }
  }
  auto& s = unacked_.front();
  uint32_t segEnd = s.seq + (uint32_t)s.data.size();
  if (start >= segEnd) return;  // 前缀全部收到：交给 RTO
  size_t off = start - s.seq;
  std::vector<uint8_t> data(s.data.begin() + (std::ptrdiff_t)off, s.data.end());
  uint32_t ack;
  {
    std::lock_guard<std::mutex> ml(mu_);
    if (closed_) return;
    ack = localAck_;
  }
  if (engine_->hasLog()) {
    engine_->log("tcp fast retransmit len=" + std::to_string(data.size()));
  }
  engine_->sendTcpSegment(dstIp_, clientIp_, dstPort_, clientPort_, start, ack,
                          kFlagACK | kFlagPSH, winField(), {}, data.data(), data.size());
  s.retrans++;
  lastRetransUs_ = now;
  lastSendUs_ = now;  // RTO 计时从重传重新开始
}

void TcpFlow::rtoTick() {
  // 引擎 epoll 线程每 250ms tick 调用一次（原每流一个定时器线程）。
  // 返回 true 表示本流已终结（RTO 耗尽 RST），引擎需从流表移除。
  std::lock_guard<std::mutex> lock(sendMu_);
  if (closed_) return;
  if (unacked_.empty()) return;
  int64_t now = nowUs();
  if (now - lastSendUs_ < rtoUs_) return;
  auto& s = unacked_.front();
  if (s.retrans >= kMaxRetrans) {
    // 重传耗尽（≈5s）：对客户端 RST，终结本流（远端流一并关闭）。
    std::unique_ptr<ByteStream> st;
    {
      std::lock_guard<std::mutex> ml(mu_);
      if (closed_) return;
      closed_ = true;
      sendSegmentLocked(kFlagRST | kFlagACK, nullptr, 0, false);
      st = std::move(stream_);
    }
    if (st) st->close();
    removeSelf();
    return;
  }
  s.retrans++;
  rtoUs_ = std::min<int64_t>(rtoUs_ * 2, 4LL * 1000 * 1000);  // 指数退避
  lastSendUs_ = now;
  uint32_t ack;
  {
    std::lock_guard<std::mutex> ml(mu_);
    if (closed_) return;
    ack = localAck_;
  }
  if (engine_->hasLog()) {
    engine_->log("tcp rto retransmit len=" + std::to_string(s.data.size()));
  }
  engine_->sendTcpSegment(dstIp_, clientIp_, dstPort_, clientPort_, s.seq, ack,
                          kFlagACK | kFlagPSH, winField(), {}, s.data.data(),
                          s.data.size());
}

void TcpFlow::removeSelf() {
  engine_->removeTcpFlow(tcpKey(clientIp_, clientPort_, dstIp_, dstPort_));
}

void TcpFlow::close() {
  {
    std::lock_guard<std::mutex> lock(mu_);
    closed_ = true;
  }
  if (stream_) stream_->close();
  if (worker_.joinable()) {
    if (worker_.get_id() == std::this_thread::get_id()) {
      worker_.detach();
    } else {
      worker_.join();
    }
  }
}

}  // namespace dc
