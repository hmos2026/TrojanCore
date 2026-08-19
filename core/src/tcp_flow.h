#pragma once

#include <atomic>
#include <cstdint>
#include <deque>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include "packet.h"
#include "stream.h"

namespace dc {

class Engine;

// 一条 TUN TCP 流。角色是透明 TCP 代理：
// 手机 TCP 栈 <-> tun <-> TcpFlow <-> 远端流（mux/直连）<-> 目标。
//
// 窗口缩放 / SACK / 重传（v2 #3）：
// - SYN 协商窗口缩放（客户端 WS 值 + 我们通告 512KB 窗口）与 SACK；
// - 客户端数据乱序时缓冲并携带 SACK 块 ACK，gap 补齐后按序投递；
// - 发送侧跟踪未确认段，尊重客户端通告窗口（含 0 窗口停发），
//   3 个纯 dup-ACK 快速重传（按 SACK 缺失前缀），RTO（500ms 起，
//   指数退避封顶 4s）超时重传，重传耗尽 RST 终结；
// - 客户端重发 SYN 时补发 SYN-ACK（避免握手丢失卡 9s）。
class TcpFlow : public std::enable_shared_from_this<TcpFlow> {
 public:
  TcpFlow(Engine* engine, const Addr& clientIp, uint16_t clientPort,
          const Addr& dstIp, uint16_t dstPort);
  ~TcpFlow();

  void handleSegment(const uint8_t* tcpData, size_t len);
  // 数据面事件回调（引擎 epoll 线程调用）：
  // 远端 fd 可读：read → 切片入 blockedSend_ → 按客户端窗口 pump。
  void onRemoteReadable();
  // 远端 fd 可写：flush 发往远端的 writeBuf_。
  void onRemoteWritable();
  // 引擎 250ms tick 调用：RTO 检查/重传（原独立定时器线程）。
  void rtoTick();
  void close();
  bool isClosed() const { return closed_.load(); }
  // 引擎在流建立后注册 fd；wantWrite=true 时注册 EPOLLOUT。
  int fd() const;

 private:
  void startWorker();
  void workerMain();
  void handleAck(uint32_t ack, uint16_t winField,
                 const std::vector<TcpOptions::SackBlock>& sacked);
  void sendAckLocked();
  void sendSynAck();
  void resendSynAckLocked();
  void sendFin();
  bool sendSegmentLocked(uint8_t flags, const uint8_t* payload, size_t payloadLen, bool psh);
  void sendToRemote(const uint8_t* data, size_t len);
  // 把 writeBuf_/pending_ 数据尽力写入远端；kWantWrite 时注册 EPOLLOUT。
  // 调用方必须已持 sendMu_（与 pumpSendLocked 同模式）。
  void tryFlushWriteLocked();
  // 直连流首包嗅探到 PAC 域名时，改为走隧道（对客户端透明）。
  void maybeSwitchToTunnel(const uint8_t* data, size_t len, std::string& err);
  void removeSelf();

  // ---- 窗口缩放 / SACK / 重传 ----
  void parseSynOptions(const TcpSegment& seg);
  void bufferOoo(const TcpSegment& seg);           // 乱序缓冲（需持 mu_）
  void pumpSendLocked();                           // 窗口允许时发 blockedSend_（需持 sendMu_）
  void maybeFastRetransmitLocked(const std::vector<TcpOptions::SackBlock>& sacked);
  uint16_t winField() const;

  Engine* engine_;
  Addr clientIp_;
  uint16_t clientPort_;
  Addr dstIp_;
  uint16_t dstPort_;
  uint16_t mss_;

  std::mutex mu_;
  bool synSeen_ = false;
  bool workerStarted_ = false;
  bool established_ = false;
  std::atomic<bool> closed_{false};
  bool remoteWriteClosed_ = false;
  uint32_t localSeq_ = 0;  // 发给手机的下一序号
  uint32_t localAck_ = 0;  // 期望从手机收到的下一序号

  // 接收侧协商与窗口
  uint8_t clientWsShift_ = 0;  // 客户端窗口缩放值（SYN 解析，0 = 未协商）
  static constexpr uint8_t kOurWsShift = 7;
  static constexpr uint32_t kOurWinBytes = 512 * 1024;  // 我们通告的接收窗口
  bool sackPeer_ = false;  // 对端支持 SACK

  // 客户端数据乱序缓冲（仅 runLoop 线程访问，mu_ 保护）
  struct OooBlock {
    uint32_t left;
    std::vector<uint8_t> data;
  };
  std::map<uint32_t, OooBlock> ooo_;  // key = left，升序
  size_t oooBytes_ = 0;
  static constexpr size_t kMaxOooBytes = 256 * 1024;

  // 发送侧（sendMu_ 保护）
  struct SentSeg {
    uint32_t seq;
    std::vector<uint8_t> data;
    int64_t sentUs;
    int retrans = 0;
  };
  std::deque<SentSeg> unacked_;         // 已发未确认（升序）
  std::deque<std::vector<uint8_t>> blockedSend_;  // 窗口堵塞待发
  size_t blockedBytes_ = 0;
  // 每流待发队列上限：5G 高延迟（BDP 大）下视频下载队列容易积压，
  // 256KB 会频繁触发暂停读震荡（视频间歇饿死）。512KB 匹配 5G BDP，
  // 128 流最坏 64MB，可接受。真死流由 RTO 终结，不会无限积压。
  static constexpr size_t kMaxBlockedSend = 512 * 1024;
  static constexpr int kMaxRetrans = 10;     // 重传耗尽（≈5s）后 RST
  static constexpr int64_t kRtoUs = 500 * 1000;
  uint32_t lastAck_ = 0;         // 客户端累积确认（发送侧基准）
  uint32_t clientWinBytes_ = 65535;  // 客户端通告窗口（按缩放还原为字节）
  int dupAckCount_ = 0;
  int64_t rtoUs_ = kRtoUs;
  int64_t lastSendUs_ = 0;       // 最近一次发送（RTO 判据）
  int64_t lastRetransUs_ = 0;    // 最近一次快速重传（防连发）

  std::unique_ptr<ByteStream> stream_;
  std::mutex sendMu_;
  // 已建立连接后发往远端的待写数据（写背压缓冲，EPOLLOUT 驱动）。
  // sendMu_ 保护；连接建立前数据走 pending_。
  std::deque<std::vector<uint8_t>> writeBuf_;
  std::deque<std::vector<uint8_t>> pending_;
  std::thread worker_;
  uint64_t flowGen_ = 0;  // 流代际：maybeSwitchToTunnel 换流后递增，
                          // 数据面据此识别"旧流被替换"而非连接断开
  bool fdRegistered_ = false;  // 远端 fd 是否已注册进引擎 epoll（sendMu_ 保护）
  bool readPaused_ = false;    // 队列积压暂停读（背压，sendMu_ 保护）
  bool sniffed_ = false;       // 已做过 SNI 嗅探（sendToRemote 首包只嗅一次）
};

}  // namespace dc
