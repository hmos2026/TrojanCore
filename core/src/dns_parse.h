#pragma once

#include <cstdint>
#include <cstddef>
#include <string>
#include <vector>

#include "packet.h"

namespace dc {

// 解析 DNS 报文第一个 question 的域名字符串（小写）。
bool dnsParseFirstQuestion(const uint8_t* pkt, size_t len, std::string& domain);

// 解析 DNS 报文第一个 question 的查询类型（A=1, AAAA=28, ...）。
bool dnsParseQuestionType(const uint8_t* pkt, size_t len, uint16_t& qtype);

// 解析 DNS 响应 answer 记录的最小 TTL（秒）；无 answer 记录时返回 false。
bool dnsParseMinTtl(const uint8_t* pkt, size_t len, uint32_t& minTtl);

// 解析 DNS 响应中的所有 A 记录地址（保持项目内部网络字节序 uint32_t）。
bool dnsExtractARecords(const uint8_t* pkt, size_t len, std::vector<uint32_t>& ips);

// 解析 DNS 响应中的所有 AAAA 记录地址（16 字节网络序）。
bool dnsExtractAaaaRecords(const uint8_t* pkt, size_t len, std::vector<Addr>& addrs);

}  // namespace dc
