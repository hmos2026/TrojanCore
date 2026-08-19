#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <csignal>

#include <fstream>
#include <iostream>
#include <sstream>
#include <string>

#include "../src/trojan_client.h"

using namespace dc;

static bool readFile(const std::string& path, std::string& out) {
  std::ifstream f(path, std::ios::binary);
  if (!f) return false;
  std::ostringstream ss;
  ss << f.rdbuf();
  out = ss.str();
  return true;
}

int main(int argc, char** argv) {
  // 与引擎一致：向已关闭的 socket 写数据（mock 提前断开场景）会触发
  // SIGPIPE 直接杀死测试进程，改由 writeAll 的错误码处理。
  signal(SIGPIPE, SIG_IGN);
  if (argc < 6) {
    fprintf(stderr, "usage: %s <server> <port> <password> <cert.pem> <target-ip>\n", argv[0]);
    return 2;
  }
  std::string server = std::string(argv[1]) + ":" + argv[2];
  std::string password = argv[3];
  std::string certPem;
  if (!readFile(argv[4], certPem)) {
    fprintf(stderr, "read cert failed\n");
    return 2;
  }
  std::string target = argv[5];
  bool httpMode = argc > 6 && std::string(argv[6]) == "http";

  TrojanClient client(server, password, certPem);
  std::string err;
  if (!client.init(err)) {
    fprintf(stderr, "client init failed: %s\n", err.c_str());
    return 1;
  }

  // TCP echo
  {
    auto s = client.openTcp(target, 80, err);
    if (!s) {
      fprintf(stderr, "openTcp failed: %s\n", err.c_str());
      return 1;
    }
    const char* msg = "hello-dshconnect";
    if (httpMode) {
      const char* req = "GET / HTTP/1.1\r\nHost: www.baidu.com\r\nConnection: close\r\n\r\n";
      if (!s->writeAll(req, strlen(req), err)) {
        fprintf(stderr, "tcp write failed: %s\n", err.c_str());
        return 1;
      }
      std::string resp;
      char buf[4096];
      while (true) {
        int n = s->read(buf, sizeof(buf));
        if (n <= 0) break;
        resp.append(buf, (size_t)n);
      }
      bool ok = resp.rfind("HTTP/", 0) == 0;
      printf("tcp http via trojan: %s (first line: %.60s)\n", ok ? "PASS" : "FAIL",
             resp.substr(0, resp.find("\r\n")).c_str());
      if (!ok) return 1;
    } else {
      if (!s->writeAll(msg, strlen(msg), err)) {
        fprintf(stderr, "tcp write failed: %s\n", err.c_str());
        return 1;
      }
      char buf[128] = {0};
      int total = 0;
      while (total < (int)strlen(msg)) {
        int n = s->read(buf + total, strlen(msg) - total);
        if (n <= 0) {
          fprintf(stderr, "tcp read failed n=%d total=%d\n", n, total);
          return 1;
        }
        total += n;
      }
      if (memcmp(buf, msg, strlen(msg)) != 0) {
        fprintf(stderr, "tcp echo mismatch\n");
        return 1;
      }
      printf("tcp echo via trojan: PASS\n");
    }
  }

  // UDP echo（http 模式只验证 TCP，避免依赖目标机器的 UDP 服务）
  if (!httpMode) {
    auto u = client.openUdp(target, 53, err);
    if (!u) {
      fprintf(stderr, "openUdp failed: %s\n", err.c_str());
      return 1;
    }
    const char* msg = "udp-echo";
    if (!u->writePacket(msg, strlen(msg), err)) {
      fprintf(stderr, "udp write failed: %s\n", err.c_str());
      return 1;
    }
    std::vector<uint8_t> reply;
    int n = u->readPacket(reply);
    if (n != (int)strlen(msg) || memcmp(reply.data(), msg, strlen(msg)) != 0) {
      fprintf(stderr, "udp echo mismatch n=%d\n", n);
      return 1;
    }
    printf("udp echo via trojan: PASS\n");
  }

  // kill switch 健康度：初始健康；连续 3 次失败后隧道标记不健康并进入
  // 冷却期，冷却期内 openTcp/openUdp 快速失败（不做实际连接）。
  {
    std::string deadServer = std::string(argv[1]) + ":1";  // 死端口模拟服务器宕机
    TrojanClient deadClient(deadServer, password, certPem);
    std::string derr;
    if (!deadClient.init(derr)) {
      fprintf(stderr, "kill switch client init failed: %s\n", derr.c_str());
      return 1;
    }
    if (!deadClient.tunnelHealthy()) {
      fprintf(stderr, "kill switch: fresh client should be healthy\n");
      return 1;
    }
    for (int i = 0; i < 3; i++) {
      auto s = deadClient.openTcp(target, 80, derr);
      if (s) {
        fprintf(stderr, "kill switch: expected fail but got stream\n");
        return 1;
      }
    }
    if (deadClient.tunnelHealthy()) {
      fprintf(stderr, "kill switch: tunnel should be unhealthy after 3 fails\n");
      return 1;
    }
    auto s = deadClient.openTcp(target, 80, derr);
    if (s || derr.find("cooling down") == std::string::npos) {
      fprintf(stderr, "kill switch: cooldown should fast-fail, got: %s\n", derr.c_str());
      return 1;
    }
    auto u = deadClient.openUdp(target, 53, derr);
    if (u || derr.find("cooling down") == std::string::npos) {
      fprintf(stderr, "kill switch: udp cooldown should fast-fail, got: %s\n", derr.c_str());
      return 1;
    }
    printf("kill switch (cooldown) test: PASS\n");
  }

  // failover：配置备用服务器列表后，连续 3 次失败触发自动切换，
  // 当前服务器变为备用项，且冷却被重置（新服务器可立即建连）。
  {
    std::string deadServer = std::string(argv[1]) + ":1";  // 死端口
    TrojanClient foClient(deadServer, password, certPem);
    std::string ferr;
    if (!foClient.init(ferr)) {
      fprintf(stderr, "failover client init failed: %s\n", ferr.c_str());
      return 1;
    }
    foClient.configureServers({deadServer, server});
    if (foClient.currentServer() != deadServer) {
      fprintf(stderr, "failover: should keep current server, got %s\n",
              foClient.currentServer().c_str());
      return 1;
    }
    for (int i = 0; i < 3; i++) {
      auto s = foClient.openTcp(target, 80, ferr);
      if (s) {
        fprintf(stderr, "failover: expected fail but got stream\n");
        return 1;
      }
    }
    if (!foClient.maybeFailover()) {
      fprintf(stderr, "failover: should switch to backup\n");
      return 1;
    }
    if (foClient.currentServer() != server) {
      fprintf(stderr, "failover: current server should be %s, got %s\n",
              server.c_str(), foClient.currentServer().c_str());
      return 1;
    }
    auto s = foClient.openTcp(target, 80, ferr);
    if (!s) {
      fprintf(stderr, "failover: openTcp after switch failed: %s\n", ferr.c_str());
      return 1;
    }
    printf("failover test: PASS\n");
  }

  printf("all trojan client tests passed\n");
  return 0;
}
