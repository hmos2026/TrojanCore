#include "udp_relay.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#include "net_util.h"

namespace dc {

UdpRelayStream::~UdpRelayStream() {
  close();
}

bool UdpRelayStream::open(const std::string& serverAddr, const std::string& token,
                          uint32_t targetIp, uint16_t targetPort, std::string& err) {
  token_ = token;
  targetIp_ = targetIp;
  targetPort_ = targetPort;
  if (!splitHostPort(serverAddr, serverHost_, serverPort_, 8888)) {
    err = "bad udp relay addr";
    return false;
  }

  struct addrinfo hints;
  memset(&hints, 0, sizeof(hints));
  hints.ai_family = AF_UNSPEC;
  hints.ai_socktype = SOCK_DGRAM;
  char portStr[16] = {0};
  snprintf(portStr, sizeof(portStr), "%d", serverPort_);
  struct addrinfo* res = nullptr;
  int rc = getaddrinfo(serverHost_.c_str(), portStr, &hints, &res);
  if (rc != 0) {
    err = "udp relay getaddrinfo failed";
    return false;
  }
  for (struct addrinfo* ai = res; ai != nullptr; ai = ai->ai_next) {
    fd_ = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
    if (fd_ < 0) continue;
    if (connect(fd_, ai->ai_addr, ai->ai_addrlen) == 0) {
      int buf = 1024 * 1024;
      setsockopt(fd_, SOL_SOCKET, SO_SNDBUF, &buf, sizeof(buf));
      setsockopt(fd_, SOL_SOCKET, SO_RCVBUF, &buf, sizeof(buf));
      // 数据面非阻塞（引擎 epoll 驱动）：取消收超时 + O_NONBLOCK。
      setSocketTimeout(fd_, 0);
      int flags = fcntl(fd_, F_GETFL, 0);
      if (flags >= 0) fcntl(fd_, F_SETFL, flags | O_NONBLOCK);
      freeaddrinfo(res);
      return true;
    }
    ::close(fd_);
    fd_ = -1;
  }
  freeaddrinfo(res);
  err = "udp relay connect failed";
  return false;
}

bool UdpRelayStream::writePacket(const void* payload, size_t len, std::string& err) {
  if (fd_ < 0 || len > 65507) return false;
  // [token][atyp=IPv4][ip 4B][port 2B][payload]
  std::vector<uint8_t> frame;
  frame.reserve(token_.size() + 7 + len);
  frame.insert(frame.end(), token_.begin(), token_.end());
  frame.push_back(0x01);
  const uint8_t* ip = reinterpret_cast<const uint8_t*>(&targetIp_);
  frame.insert(frame.end(), ip, ip + 4);
  frame.push_back((uint8_t)((targetPort_ >> 8) & 0xff));
  frame.push_back((uint8_t)(targetPort_ & 0xff));
  frame.insert(frame.end(), static_cast<const uint8_t*>(payload),
               static_cast<const uint8_t*>(payload) + len);
  ssize_t n = send(fd_, frame.data(), frame.size(), 0);
  if (n < 0) {
    if (errno == EAGAIN || errno == EWOULDBLOCK) {
      err = "want";
      return false;
    }
    err = strerror(errno);
    return false;
  }
  if (n != (ssize_t)frame.size()) {
    err = "short send";
    return false;
  }
  return true;
}

int UdpRelayStream::readPacket(std::vector<uint8_t>& out) {
  if (fd_ < 0) return -1;
  out.resize(65535);
  ssize_t n = recv(fd_, out.data(), out.size(), 0);
  if (n < 0) {
    out.clear();
    if (errno == EAGAIN || errno == EWOULDBLOCK) return kWantRead;
    return -1;
  }
  if (n == 0) {
    out.clear();
    return 0;
  }
  out.resize((size_t)n);
  return (int)n;
}

void UdpRelayStream::close() {
  if (fd_ >= 0) {
    ::shutdown(fd_, SHUT_RDWR);
    ::close(fd_);
    fd_ = -1;
  }
}

}  // namespace dc
