#!/usr/bin/env python3
"""从 petronny/gfwlist2pac 的 gfwlist.pac 提取代理域名，生成 C++ 嵌入表。

PAC 结构:
  var rules = [ [direct, direct], [directExceptions, proxyDomains] ];
本工具取 rules[1][1]（代理域名列表）。
"""
import json
import re
import sys
from pathlib import Path

SRC = Path("core/pac/data/gfwlist.pac")
DST = Path("core/src/pac_domains.inc")


def main() -> int:
    text = SRC.read_text(encoding="utf-8", errors="ignore")
    m = re.search(r"var rules = (\[.*?\]);", text, re.S)
    if not m:
        print("cannot find rules in PAC", file=sys.stderr)
        return 1
    rules = json.loads(m.group(1))
    proxy = rules[1][1]
    domains = []
    for item in proxy:
        if isinstance(item, str):
            d = item.strip().lower()
            if d and d not in domains:
                domains.append(d)
    domains.sort()
    with DST.open("w") as f:
        f.write("// Auto-generated from gfwlist.pac by tools/gen_pac_inc.py. Do not edit.\n")
        f.write("static const char* const kPacProxyDomains[] = {\n")
        for d in domains:
            f.write(f'  "{d}",\n')
        f.write("};\n")
        f.write(f"static const unsigned int kPacProxyDomainCount = {len(domains)};\n")
    print(f"generated {DST}: {len(domains)} proxy domains")
    return 0


if __name__ == "__main__":
    sys.exit(main())
