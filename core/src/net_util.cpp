#include "net_util.h"

#include <arpa/inet.h>
#include <fcntl.h>
#include <netdb.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#include <memory>

namespace dc {

bool splitHostPort(const std::string& addr, std::string& host, int& port, int defaultPort) {
  if (addr.empty()) return false;
  if (addr[0] == '[') {
    size_t end = addr.find(']');
    if (end == std::string::npos) return false;
    host = addr.substr(1, end - 1);
    if (end + 1 < addr.size()) {
      if (addr[end + 1] != ':') return false;
      port = atoi(addr.c_str() + end + 2);
    } else {
      port = defaultPort;
    }
    return !host.empty() && port > 0 && port <= 65535;
  }
  size_t pos = addr.rfind(':');
  if (pos == std::string::npos) {
    host = addr;
    port = defaultPort;
    return !host.empty();
  }
  if (addr.find(':') != pos) {
    // 多个冒号：裸 IPv6（无端口）。
    host = addr;
    port = defaultPort;
    return true;
  }
  host = addr.substr(0, pos);
  port = atoi(addr.c_str() + pos + 1);
  return !host.empty() && port > 0 && port <= 65535;
}

int tcpConnect(const std::string& host, int port, int timeoutSec, std::string& err) {
  struct addrinfo hints;
  memset(&hints, 0, sizeof(hints));
  hints.ai_family = AF_UNSPEC;
  hints.ai_socktype = SOCK_STREAM;

  char portStr[16] = {0};
  snprintf(portStr, sizeof(portStr), "%d", port);
  struct addrinfo* res = nullptr;
  int rc = getaddrinfo(host.c_str(), portStr, &hints, &res);
  if (rc != 0) {
    err = "getaddrinfo(" + host + "): " + gai_strerror(rc);
    return -1;
  }
  std::unique_ptr<addrinfo, decltype(&freeaddrinfo)> guard(res, freeaddrinfo);

  int fd = -1;
  for (struct addrinfo* ai = res; ai != nullptr; ai = ai->ai_next) {
    fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
    if (fd < 0) continue;

    struct timeval tv;
    tv.tv_sec = timeoutSec;
    tv.tv_usec = 0;
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    if (connect(fd, ai->ai_addr, ai->ai_addrlen) == 0) {
      return fd;
    }
    err = std::string("connect: ") + strerror(errno);
    close(fd);
    fd = -1;
  }
  return -1;
}

bool setSocketTimeout(int fd, int timeoutSec) {
  struct timeval tv;
  tv.tv_sec = timeoutSec;
  tv.tv_usec = 0;
  return setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) == 0 &&
         setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv)) == 0;
}

void closeFd(int& fd) {
  if (fd >= 0) {
    ::close(fd);
    fd = -1;
  }
}

std::string sockaddrIp(const sockaddr* sa) {
  char buf[INET6_ADDRSTRLEN] = {0};
  if (sa->sa_family == AF_INET) {
    const sockaddr_in* v4 = reinterpret_cast<const sockaddr_in*>(sa);
    inet_ntop(AF_INET, &v4->sin_addr, buf, sizeof(buf));
  } else if (sa->sa_family == AF_INET6) {
    const sockaddr_in6* v6 = reinterpret_cast<const sockaddr_in6*>(sa);
    inet_ntop(AF_INET6, &v6->sin6_addr, buf, sizeof(buf));
  }
  return std::string(buf);
}

}  // namespace dc
