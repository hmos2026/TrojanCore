#include <stdio.h>

#include "../src/common.h"
#include "../src/geoip.h"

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
  CHECK(geoipCount() > 1000);
  CHECK(geoipIsCN(ipv4FromString("223.5.5.5")));
  CHECK(geoipIsCN(ipv4FromString("114.114.114.114")));
  CHECK(geoipIsCN(ipv4FromString("1.1.8.1")));
  CHECK(!geoipIsCN(ipv4FromString("8.8.8.8")));
  CHECK(!geoipIsCN(ipv4FromString("1.1.1.1")));
  // 重复调用应保持幂等
  CHECK(geoipCount() == geoipCount());
  if (failures != 0) {
    printf("%d test(s) failed\n", failures);
    return 1;
  }
  printf("all geoip tests passed (%zu prefixes)\n", geoipCount());
  return 0;
}
