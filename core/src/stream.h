#pragma once

#include <cstdint>
#include <cstddef>
#include <string>
#include <vector>

namespace dc {

// 非阻塞流状态码：read/write 在底层需要等待事件时返回。
// 引擎 epoll 单线程驱动所有流（v2 重构）：fd 可读/可写事件到达后
// 调用对应方法，返回 kWant* 则继续等事件，避免每流常驻线程。
constexpr int kWantRead = -2;   // 等底层 fd 可读（EPOLLIN）
constexpr int kWantWrite = -3;  // 等底层 fd 可写（EPOLLOUT）

// TCP 字节流抽象：Trojan TLS 流和直连 TCP socket 共用。
//
// 两阶段使用（线程模型）：
// - 连接阶段：由连接 worker 线程调用阻塞式 connect/writeAll（建连
//   完成后线程退出，不常驻）；
// - 数据面：全部在引擎 epoll 线程调用 read/write（非阻塞语义），
//   返回 kWant* 时由引擎注册对应 epoll 事件。
class ByteStream {
 public:
  virtual ~ByteStream() = default;
  // 返回 >0 已读字节 / 0 对端关闭 / kWantRead / kWantWrite / <0 错误。
  virtual int read(void* buf, size_t len) = 0;
  // 尝试写（非阻塞）：返回已写字节数（0..len），或 kWantRead/kWantWrite
  // （本次未写，需等事件后重试），<0 错误。
  virtual int write(const void* buf, size_t len) = 0;
  // 底层 fd（epoll 注册用）；无效返回 -1。
  virtual int fd() const = 0;
  // 阻塞式全量写：仅连接阶段（worker 线程）使用。
  virtual bool writeAll(const void* buf, size_t len, std::string& err) = 0;
  virtual void close() = 0;
  virtual void closeWrite() = 0;

  // 已发送首包中的 TLS SNI（仅直连流会解析；Trojan 流走隧道无意义）。
  // 未识别时返回空串。
  virtual std::string sniffedSni() { return std::string(); }
};

// UDP 报文流抽象：Trojan UDP 关联和直连 UDP socket 共用。
// 全部方法在引擎 epoll 线程调用（连接阶段沿用 UdpFlow 的 worker 线程）。
class UdpStream {
 public:
  virtual ~UdpStream() = default;
  // 发送一帧：true 已写入；false 且 err=="want" 表示需等 EPOLLOUT 重试
  // （调用方缓冲报文并注册写事件），其它 false 为错误。
  virtual bool writePacket(const void* payload, size_t len, std::string& err) = 0;
  // 读取一帧：返回 >0 报文长度 / 0 EOF / kWantRead / kWantWrite / <0 错误。
  virtual int readPacket(std::vector<uint8_t>& out) = 0;
  // 底层 fd（epoll 注册用）；无效返回 -1。
  virtual int fd() const = 0;
  virtual void close() = 0;
};

}  // namespace dc
