#include "direct_stream.h"

#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <string.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#include "net_util.h"
#include "sni_sniffer.h"

namespace dc {

DirectTcpStream::~DirectTcpStream() {
  close();
}

bool DirectTcpStream::connect(const std::string& host, int port, std::string& err) {
  fd_ = tcpConnect(host, port, 10, err);
  if (fd_ < 0) return false;
  int one = 1;
  setsockopt(fd_, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
  int buf = 1024 * 1024;
  setsockopt(fd_, SOL_SOCKET, SO_SNDBUF, &buf, sizeof(buf));
  setsockopt(fd_, SOL_SOCKET, SO_RCVBUF, &buf, sizeof(buf));
  // TCP 流允许空闲，取消收发超时；数据面非阻塞（引擎 epoll 驱动）。
  setSocketTimeout(fd_, 0);
  int flags = fcntl(fd_, F_GETFL, 0);
  if (flags >= 0) fcntl(fd_, F_SETFL, flags | O_NONBLOCK);
  return true;
}

int DirectTcpStream::read(void* buf, size_t len) {
  if (fd_ < 0) return -1;
  ssize_t n = ::recv(fd_, buf, len, 0);
  if (n == 0) return 0;
  if (n < 0) {
    if (errno == EAGAIN || errno == EWOULDBLOCK) return kWantRead;
    if (errno == EINTR) return kWantRead;
    return -1;
  }
  return (int)n;
}

int DirectTcpStream::write(const void* buf, size_t len) {
  if (fd_ < 0) return -1;
  // 首包通常是 TLS ClientHello（浏览器对 HTTPS 站点），顺带嗅探 SNI，
  // 供 TcpFlow 判断"国内 IP 但域名属于 PAC"的连接是否该改走隧道。
  if (!sniffed_) {
    sniffed_ = true;
    sni_ = sniffTlsSni(static_cast<const uint8_t*>(buf), len);
  }
  ssize_t n = ::send(fd_, buf, len, 0);
  if (n < 0) {
    if (errno == EAGAIN || errno == EWOULDBLOCK) return kWantWrite;
    if (errno == EINTR) return kWantRead;
    return -1;
  }
  return (int)n;
}

bool DirectTcpStream::writeAll(const void* buf, size_t len, std::string& err) {
  if (fd_ < 0) return false;
  // 首包通常是 TLS ClientHello（浏览器对 HTTPS 站点），顺带嗅探 SNI，
  // 供 TcpFlow 判断"国内 IP 但域名属于 PAC"的连接是否该改走隧道。
  if (!sniffed_) {
    sniffed_ = true;
    sni_ = sniffTlsSni(static_cast<const uint8_t*>(buf), len);
  }
  const uint8_t* p = static_cast<const uint8_t*>(buf);
  size_t off = 0;
  while (off < len) {
    ssize_t n = ::send(fd_, p + off, len - off, 0);
    if (n < 0) {
      if (errno == EINTR) continue;
      err = strerror(errno);
      return false;
    }
    off += (size_t)n;
  }
  return true;
}

void DirectTcpStream::close() {
  if (fd_ >= 0) {
    ::shutdown(fd_, SHUT_RDWR);
    ::close(fd_);
    fd_ = -1;
  }
}

void DirectTcpStream::closeWrite() {
  if (fd_ >= 0) {
    ::shutdown(fd_, SHUT_WR);
  }
}

DirectUdpStream::~DirectUdpStream() {
  close();
}

bool DirectUdpStream::open(const std::string& host, int port, std::string& err) {
  struct addrinfo hints;
  memset(&hints, 0, sizeof(hints));
  hints.ai_family = AF_UNSPEC;
  hints.ai_socktype = SOCK_DGRAM;
  char portStr[16] = {0};
  snprintf(portStr, sizeof(portStr), "%d", port);

  struct addrinfo* res = nullptr;
  int rc = getaddrinfo(host.c_str(), portStr, &hints, &res);
  if (rc != 0) {
    err = "getaddrinfo failed";
    return false;
  }
  for (struct addrinfo* ai = res; ai != nullptr; ai = ai->ai_next) {
    fd_ = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
    if (fd_ < 0) continue;
    if (::connect(fd_, ai->ai_addr, ai->ai_addrlen) == 0) {
      // 数据面非阻塞（引擎 epoll 驱动）。
      int flags = fcntl(fd_, F_GETFL, 0);
      if (flags >= 0) fcntl(fd_, F_SETFL, flags | O_NONBLOCK);
      freeaddrinfo(res);
      return true;
    }
    ::close(fd_);
    fd_ = -1;
  }
  freeaddrinfo(res);
  err = "udp connect failed";
  return false;
}

bool DirectUdpStream::writePacket(const void* payload, size_t len, std::string& err) {
  if (fd_ < 0) return false;
  ssize_t n = ::send(fd_, payload, len, 0);
  if (n < 0) {
    err = strerror(errno);
    return false;
  }
  return (size_t)n == len;
}

int DirectUdpStream::readPacket(std::vector<uint8_t>& out) {
  if (fd_ < 0) return -1;
  out.resize(65535);
  ssize_t n = ::recv(fd_, out.data(), out.size(), 0);
  if (n < 0) {
    out.clear();
    if (errno == EAGAIN || errno == EWOULDBLOCK) return kWantRead;
    return -1;
  }
  out.resize((size_t)n);
  return (int)n;
}

void DirectUdpStream::close() {
  if (fd_ >= 0) {
    ::shutdown(fd_, SHUT_RDWR);
    ::close(fd_);
    fd_ = -1;
  }
}

}  // namespace dc
