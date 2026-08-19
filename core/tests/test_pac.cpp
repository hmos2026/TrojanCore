#include <stdio.h>

#include "../src/pac.h"

using namespace dc;

static int failures = 0;
#define CHECK(cond)                                                    \
  do {                                                                 \
    if (!(cond)) {                                                     \
      printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);           \
      failures++;                                                      \
    }                                                                  \
  } while (0)

static const char* kSamplePac =
    "var proxy = 'SOCKS5 127.0.0.1:1080';\n"
    "var rules = [\n"
    "  [ [], [] ],\n"
    "  [ [\"direct.example\"], [\"proxy.example\", \"google.com\"] ]\n"
    "];\n";

int main() {
  CHECK(pacDomainCount() > 1000);
  CHECK(pacIsProxyDomain("google.com"));
  CHECK(pacIsProxyDomain("www.google.com"));
  CHECK(pacIsProxyDomain("youtube.com"));
  CHECK(!pacIsProxyDomain("baidu.com"));

  // 自定义代理域名
  pacConfigure(true, "myproxy.example", "", "");
  CHECK(pacIsProxyDomain("myproxy.example"));
  CHECK(pacIsProxyDomain("a.myproxy.example"));

  // 自定义直连优先于内置 PAC
  pacConfigure(true, "", "google.com", "");
  CHECK(!pacIsProxyDomain("google.com"));
  CHECK(!pacIsProxyDomain("www.google.com"));

  // 关闭 PAC
  pacConfigure(false, "", "", "");
  CHECK(!pacIsProxyDomain("google.com"));

  // 下载 PAC 解析
  pacConfigure(true, "", "", kSamplePac);
  CHECK(pacIsProxyDomain("proxy.example"));
  CHECK(!pacIsProxyDomain("direct.example"));

  std::string json = pacParseTextToJson(kSamplePac);
  CHECK(json.find("\"count\":2") != std::string::npos);
  CHECK(json.find("proxy.example") != std::string::npos);

  // 恢复默认，避免影响其他测试
  pacConfigure(true, "", "", "");

  if (failures != 0) {
    printf("%d test(s) failed\n", failures);
    return 1;
  }
  printf("all pac tests passed (%zu domains)\n", pacDomainCount());
  return 0;
}
