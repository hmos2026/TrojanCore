#include <arpa/inet.h>
#include <errno.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include <thread>
#include <vector>

#include "../src/direct_stream.h"

using namespace dc;

static int failures = 0;
#define CHECK(cond)                                                    \
  do {                                                                 \
    if (!(cond)) {                                                     \
      printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);           \
      failures++;                                                      \
    }                                                                  \
  } while (0)

int main() {
  // TCP echo server
  int lfd = socket(AF_INET, SOCK_STREAM, 0);
  struct sockaddr_in addr;
  memset(&addr, 0, sizeof(addr));
  addr.sin_family = AF_INET;
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  addr.sin_port = 0;
  bind(lfd, (struct sockaddr*)&addr, sizeof(addr));
  listen(lfd, 4);
  socklen_t alen = sizeof(addr);
  getsockname(lfd, (struct sockaddr*)&addr, &alen);
  int port = ntohs(addr.sin_port);

  std::thread server([&] {
    int c = accept(lfd, nullptr, nullptr);
    if (c >= 0) {
      char buf[64];
      ssize_t n = recv(c, buf, sizeof(buf), 0);
      if (n > 0) send(c, buf, (size_t)n, 0);
      close(c);
    }
  });

  DirectTcpStream tcp;
  std::string err;
  CHECK(tcp.connect("127.0.0.1", port, err));
  const char* msg = "direct-tcp";
  CHECK(tcp.writeAll(msg, strlen(msg), err));
  // 非阻塞语义：写后 poll 等回显可读，再 read。
  struct pollfd tpfd;
  tpfd.fd = tcp.fd();
  tpfd.events = POLLIN;
  tpfd.revents = 0;
  CHECK(poll(&tpfd, 1, 3000) > 0);
  char back[64] = {0};
  CHECK(tcp.read(back, strlen(msg)) == (int)strlen(msg));
  CHECK(memcmp(back, msg, strlen(msg)) == 0);
  tcp.close();
  server.join();
  close(lfd);
  printf("DirectTcpStream: PASS\n");

  // UDP echo server
  int ufd = socket(AF_INET, SOCK_DGRAM, 0);
  struct sockaddr_in uaddr;
  memset(&uaddr, 0, sizeof(uaddr));
  uaddr.sin_family = AF_INET;
  uaddr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  uaddr.sin_port = 0;
  bind(ufd, (struct sockaddr*)&uaddr, sizeof(uaddr));
  socklen_t ulen = sizeof(uaddr);
  getsockname(ufd, (struct sockaddr*)&uaddr, &ulen);
  int uport = ntohs(uaddr.sin_port);

  std::thread userver([&] {
    char buf[128];
    struct sockaddr_in peer;
    socklen_t plen = sizeof(peer);
    ssize_t n = recvfrom(ufd, buf, sizeof(buf), 0, (struct sockaddr*)&peer, &plen);
    if (n > 0) sendto(ufd, buf, (size_t)n, 0, (struct sockaddr*)&peer, plen);
  });

  DirectUdpStream udp;
  CHECK(udp.open("127.0.0.1", uport, err));
  const char* umsg = "direct-udp";
  CHECK(udp.writePacket(umsg, strlen(umsg), err));
  // 非阻塞语义：写后 poll 等回显可读，再 readPacket。
  struct pollfd upfd;
  upfd.fd = udp.fd();
  upfd.events = POLLIN;
  upfd.revents = 0;
  CHECK(poll(&upfd, 1, 3000) > 0);
  std::vector<uint8_t> ureply;
  int un = udp.readPacket(ureply);
  CHECK(un == (int)strlen(umsg));
  CHECK(ureply.size() == strlen(umsg) && memcmp(ureply.data(), umsg, strlen(umsg)) == 0);
  udp.close();
  userver.join();
  close(ufd);
  printf("DirectUdpStream: PASS\n");

  if (failures != 0) {
    printf("%d test(s) failed\n", failures);
    return 1;
  }
  printf("all direct stream tests passed\n");
  return 0;
}
