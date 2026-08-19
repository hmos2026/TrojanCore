#pragma once

#include <cstdint>
#include <memory>
#include <string>
#include <vector>

#include "mbedtls/ctr_drbg.h"
#include "mbedtls/entropy.h"
#include "mbedtls/net_sockets.h"
#include "mbedtls/ssl.h"

namespace dc {

// 阻塞式 TLS 客户端流。证书校验采用 pin 方式：
// 握手后取服务端证书 DER 计算 SHA-256，与配置中的证书 pin 比对。
class TlsStream {
 public:
  TlsStream();
  ~TlsStream();
  TlsStream(const TlsStream&) = delete;
  TlsStream& operator=(const TlsStream&) = delete;

  // sni 非空且非 IP 时在 ClientHello 中发送（trojan-go 服务器默认
  // verify_hostname=true，必须发与证书 CN/SAN 匹配的 SNI 才能握手）。
  bool connect(const std::string& host, int port, const std::vector<uint8_t>& pin,
               int timeoutMs, std::string& err, const std::string& sni = "");
  // 数据面非阻塞读：>0 已读 / 0 EOF / kWantRead / kWantWrite / <0 错误。
  // 内部用 mbedtls_net_recv_timeout，recv 超时映射为 kWantRead（等 EPOLLIN）。
  int read(void* buf, size_t len);
  // 数据面非阻塞写：先 poll(POLLOUT,0) 预检，可写才调 SSL_write（阻塞
  // socket 但已确认可写，单次最多写 len 字节）；返回已写字节数或
  // kWantRead/kWantWrite（kWantWrite = 需注册 EPOLLOUT）。
  int write(const void* buf, size_t len);
  // 底层 fd（epoll 注册用）；未连接返回 -1。
  int fd() const { return net_.fd; }
  // 连接阶段（worker 线程）阻塞式全量写。
  bool writeAll(const void* buf, size_t len, std::string& err);
  void setReadTimeout(int timeoutMs);
  void close();
  void closeWrite();

 private:
  mbedtls_net_context net_;
  mbedtls_entropy_context entropy_;
  mbedtls_ctr_drbg_context drbg_;
  mbedtls_ssl_context ssl_;
  mbedtls_ssl_config conf_;
  bool connected_ = false;
};

// 从 PEM 证书中计算 DER SHA-256（32 字节）。失败返回空。
std::vector<uint8_t> certPinFromPem(const std::string& pem);
// 从 PEM 证书中提取 subject CN（用作 SNI）。失败返回空。
std::string certCommonNameFromPem(const std::string& pem);

}  // namespace dc
