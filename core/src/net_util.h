#pragma once

#include <cstdint>
#include <netinet/in.h>
#include <string>

namespace dc {

// 解析 host:port，无端口时使用 defaultPort。
bool splitHostPort(const std::string& addr, std::string& host, int& port, int defaultPort = 443);

// 建立 TCP 连接（阻塞），返回 fd；失败返回 -1 并输出 err。
int tcpConnect(const std::string& host, int port, int timeoutSec, std::string& err);

// 设置 socket 收发超时。
bool setSocketTimeout(int fd, int timeoutSec);

void closeFd(int& fd);

// 把 sockaddr 转为 IP 字符串。
std::string sockaddrIp(const sockaddr* sa);

}  // namespace dc
