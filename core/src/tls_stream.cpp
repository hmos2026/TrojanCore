#include "tls_stream.h"

#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <poll.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>

#include "mbedtls/error.h"
#include "mbedtls/pem.h"
#include "mbedtls/sha256.h"
#include "mbedtls/x509.h"
#include "mbedtls/x509_crt.h"

#include "stream.h"

namespace dc {

// 非阻塞 connect + poll 超时。mbedtls_net_connect 是阻塞 connect，
// 内核 SYN 重试最长可达约 2 分钟且不可控 —— 隧道假死（如隔夜 WiFi
// 断开后服务器不可达）时每次连接都要挂满，页面表现为"一直正在连接"。
// 这里改为可超时的 connect：失败/超时按可重试的失败处理，配合内核的
// 冷却重试，网络恢复后自动连通。
static int connectWithTimeout(const std::string& host, int port, int timeoutMs,
                              std::string& err) {
  struct addrinfo hints = {};
  hints.ai_family = AF_UNSPEC;
  hints.ai_socktype = SOCK_STREAM;
  char portStr[16] = {0};
  snprintf(portStr, sizeof(portStr), "%d", port);
  struct addrinfo* res = nullptr;
  int rc = getaddrinfo(host.c_str(), portStr, &hints, &res);
  if (rc != 0) {
    err = "resolve failed";
    return -1;
  }
  int fd = -1;
  for (struct addrinfo* ai = res; ai != nullptr; ai = ai->ai_next) {
    fd = ::socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
    if (fd < 0) continue;
    // 非阻塞 connect + poll 等待，实现可超时的 TCP 连接。
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) {
      ::close(fd);
      fd = -1;
      continue;
    }
    rc = ::connect(fd, ai->ai_addr, ai->ai_addrlen);
    if (rc == 0) break;  // 立即完成
    if (errno != EINPROGRESS) {
      ::close(fd);
      fd = -1;
      continue;
    }
    struct pollfd pfd;
    pfd.fd = fd;
    pfd.events = POLLOUT;
    pfd.revents = 0;
    int pr = ::poll(&pfd, 1, timeoutMs);
    if (pr > 0 && (pfd.revents & POLLOUT) != 0) {
      int soerr = 0;
      socklen_t slen = sizeof(soerr);
      getsockopt(fd, SOL_SOCKET, SO_ERROR, &soerr, &slen);
      if (soerr == 0) break;  // 连接成功
      ::close(fd);
      fd = -1;
      continue;
    }
    // 超时（pr==0）或 poll 失败：不再尝试其它地址，保证调用方有界等待。
    if (pr == 0) err = "tcp connect timeout";
    ::close(fd);
    fd = -1;
    break;
  }
  freeaddrinfo(res);
  if (fd < 0 && err.empty()) err = "tcp connect failed";
  // 保留 O_NONBLOCK：数据面由引擎 epoll 驱动，阻塞 fd 的二次 read 会
  // 卡死引擎线程（实测隧道断流 → 系统撤销 VPN）。mbedtls 收发通过
  // read_timeout（poll 超时）与 WANT_* 返回码适配非阻塞语义。
  return fd;
}

std::string certCommonNameFromPem(const std::string& pem) {
  mbedtls_x509_crt crt;
  mbedtls_x509_crt_init(&crt);
  int rc = mbedtls_x509_crt_parse(&crt,
                                  reinterpret_cast<const unsigned char*>(pem.c_str()),
                                  pem.size() + 1);
  std::string cn;
  if (rc == 0) {
    char buf[256] = {0};
    rc = mbedtls_x509_dn_gets(buf, sizeof(buf), &crt.subject);
    if (rc > 0) {
      std::string dn(buf);
      size_t pos = dn.find("CN=");
      if (pos != std::string::npos) {
        cn = dn.substr(pos + 3);
      }
    }
  }
  mbedtls_x509_crt_free(&crt);
  return cn;
}

static void seedRng(mbedtls_entropy_context* entropy, mbedtls_ctr_drbg_context* drbg) {
  const char* pers = "dshconnect-v1";
  mbedtls_ctr_drbg_seed(drbg, mbedtls_entropy_func, entropy,
                        reinterpret_cast<const unsigned char*>(pers), strlen(pers));
}

std::vector<uint8_t> certPinFromPem(const std::string& pem) {
  mbedtls_pem_context ctx;
  mbedtls_pem_init(&ctx);
  const char* begin = "-----BEGIN CERTIFICATE-----";
  const char* end = "-----END CERTIFICATE-----";
  size_t useLen = 0;
  int rc = mbedtls_pem_read_buffer(&ctx, begin, end,
                                   reinterpret_cast<const unsigned char*>(pem.c_str()),
                                   nullptr, 0, &useLen);
  size_t derLen = 0;
  const unsigned char* der = mbedtls_pem_get_buffer(&ctx, &derLen);
  if (rc != 0 || der == nullptr || derLen == 0) {
    mbedtls_pem_free(&ctx);
    return {};
  }
  std::vector<uint8_t> pin(32);
  mbedtls_sha256(der, derLen, pin.data(), 0);
  mbedtls_pem_free(&ctx);
  return pin;
}

TlsStream::TlsStream() {
  mbedtls_net_init(&net_);
  mbedtls_entropy_init(&entropy_);
  mbedtls_ctr_drbg_init(&drbg_);
  mbedtls_ssl_init(&ssl_);
  mbedtls_ssl_config_init(&conf_);
}

TlsStream::~TlsStream() {
  close();
  mbedtls_ssl_free(&ssl_);
  mbedtls_ssl_config_free(&conf_);
  mbedtls_ctr_drbg_free(&drbg_);
  mbedtls_entropy_free(&entropy_);
  mbedtls_net_free(&net_);
}

bool TlsStream::connect(const std::string& host, int port,
                        const std::vector<uint8_t>& pin, int timeoutMs, std::string& err,
                        const std::string& sni) {
  seedRng(&entropy_, &drbg_);
  int rc = mbedtls_ssl_config_defaults(&conf_, MBEDTLS_SSL_IS_CLIENT,
                                       MBEDTLS_SSL_TRANSPORT_STREAM,
                                       MBEDTLS_SSL_PRESET_DEFAULT);
  if (rc != 0) {
    err = "mbedtls config defaults failed";
    return false;
  }
  // pin 校验在握手后手动执行，因此这里关闭 x509 校验。
  mbedtls_ssl_conf_authmode(&conf_, MBEDTLS_SSL_VERIFY_NONE);
  mbedtls_ssl_conf_rng(&conf_, mbedtls_ctr_drbg_random, &drbg_);
  mbedtls_ssl_conf_read_timeout(&conf_, timeoutMs);

  int fd = connectWithTimeout(host, port, timeoutMs, err);
  if (fd < 0) {
    return false;
  }
  net_.fd = fd;  // mbedtls_net_context 直接接管该 fd（mbedtls_net_free 负责关闭）
  if (net_.fd >= 0) {
    int one = 1;
    setsockopt(net_.fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    int buf = 1024 * 1024;
    setsockopt(net_.fd, SOL_SOCKET, SO_SNDBUF, &buf, sizeof(buf));
    setsockopt(net_.fd, SOL_SOCKET, SO_RCVBUF, &buf, sizeof(buf));
  }

  rc = mbedtls_ssl_setup(&ssl_, &conf_);
  if (rc != 0) {
    err = "mbedtls ssl setup failed";
    return false;
  }
  mbedtls_ssl_set_bio(&ssl_, &net_, mbedtls_net_send, nullptr, mbedtls_net_recv_timeout);

  // SNI：仅域名（IP 不能放 SNI 扩展）。trojan-go 服务器默认按证书
  // CN/SAN 校验 SNI，缺失会导致 handshake 被拒。
  if (!sni.empty()) {
    struct in_addr v4;
    struct in6_addr v6;
    if (inet_pton(AF_INET, sni.c_str(), &v4) != 1 &&
        inet_pton(AF_INET6, sni.c_str(), &v6) != 1) {
      mbedtls_ssl_set_hostname(&ssl_, sni.c_str());
    }
  }

  while ((rc = mbedtls_ssl_handshake(&ssl_)) != 0) {
    if (rc != MBEDTLS_ERR_SSL_WANT_READ && rc != MBEDTLS_ERR_SSL_WANT_WRITE) {
      char buf[128] = {0};
      mbedtls_strerror(rc, buf, sizeof(buf));
      err = "tls handshake failed: " + std::string(buf);
      return false;
    }
    usleep(1000);  // 非阻塞 fd：等事件（连接阶段低频，1ms 可接受）
  }

  if (!pin.empty()) {
    const mbedtls_x509_crt* peer = mbedtls_ssl_get_peer_cert(&ssl_);
    if (peer == nullptr) {
      err = "server did not provide certificate";
      return false;
    }
    unsigned char hash[32] = {0};
    mbedtls_sha256(peer->raw.p, peer->raw.len, hash, 0);
    unsigned char diff = 0;
    for (size_t i = 0; i < 32 && i < pin.size(); i++) {
      diff |= hash[i] ^ pin[i];
    }
    if (pin.size() != 32 || diff != 0) {
      err = "server certificate pin mismatch";
      return false;
    }
  }

  connected_ = true;
  return true;
}

int TlsStream::read(void* buf, size_t len) {
  if (!connected_ || buf == nullptr || len == 0) return -1;
  int n = mbedtls_ssl_read(&ssl_, static_cast<unsigned char*>(buf), len);
  if (n == MBEDTLS_ERR_SSL_WANT_READ || n == MBEDTLS_ERR_SSL_TIMEOUT) return kWantRead;
  if (n == MBEDTLS_ERR_SSL_WANT_WRITE) return kWantWrite;
  return n;  // 0 EOF，负错误
}

int TlsStream::write(const void* buf, size_t len) {
  if (!connected_ || buf == nullptr || len == 0) return -1;
  // poll 预检：socket 发送缓冲满（对端读慢）时等 EPOLLOUT，避免在
  // 引擎线程里阻塞 —— 一条流背压不能卡住整个 VPN。
  struct pollfd pfd;
  pfd.fd = net_.fd;
  pfd.events = POLLOUT;
  pfd.revents = 0;
  int pr = ::poll(&pfd, 1, 0);
  if (pr <= 0 || (pfd.revents & POLLOUT) == 0) return kWantWrite;
  int n = mbedtls_ssl_write(&ssl_, static_cast<const unsigned char*>(buf), len);
  if (n == MBEDTLS_ERR_SSL_WANT_READ || n == MBEDTLS_ERR_SSL_TIMEOUT) return kWantRead;
  if (n == MBEDTLS_ERR_SSL_WANT_WRITE) return kWantWrite;
  if (n <= 0) return -1;
  return n;  // 已写字节数（可能 < len，调用方缓冲剩余）
}

bool TlsStream::writeAll(const void* buf, size_t len, std::string& err) {
  if (!connected_) return false;
  const unsigned char* p = static_cast<const unsigned char*>(buf);
  size_t off = 0;
  while (off < len) {
    int n = mbedtls_ssl_write(&ssl_, p + off, len - off);
    if (n <= 0) {
      if (n == MBEDTLS_ERR_SSL_WANT_READ || n == MBEDTLS_ERR_SSL_WANT_WRITE) {
        usleep(1000);  // 非阻塞 fd：等事件（仅连接阶段使用 writeAll）
        continue;
      }
      err = "tls write failed";
      return false;
    }
    off += (size_t)n;
  }
  return true;
}

void TlsStream::setReadTimeout(int timeoutMs) {
  mbedtls_ssl_conf_read_timeout(&conf_, (uint32_t)timeoutMs);
}

void TlsStream::close() {
  if (connected_) {
    // 先 shutdown 唤醒可能阻塞在 recv 的读线程，再做 TLS close_notify。
    if (net_.fd >= 0) {
      ::shutdown(net_.fd, SHUT_RDWR);
    }
    mbedtls_ssl_close_notify(&ssl_);
    connected_ = false;
  }
  mbedtls_net_free(&net_);
}

void TlsStream::closeWrite() {
  if (connected_) {
    mbedtls_ssl_close_notify(&ssl_);
  }
}

}  // namespace dc
