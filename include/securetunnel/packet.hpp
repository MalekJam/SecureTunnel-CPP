#pragma once
#include <cstdint>
#include <span>
namespace st
{
  inline constexpr std::size_t tunnel_mtu = 1200;
  inline bool valid_ipv4(std::span<const std::uint8_t> p) noexcept
  {
    if (p.size() < 20 || p.size() > tunnel_mtu || (p[0] >> 4) != 4)
      return false;
    const auto header = static_cast<std::size_t>(p[0] & 15) * 4;
    const auto total = static_cast<std::size_t>(p[2]) * 256 + p[3];
    return header >= 20 && header <= p.size() && total == p.size();
  }
  inline bool allowed_ipv4(std::span<const std::uint8_t> p, bool from_client) noexcept
  {
    if (!valid_ipv4(p))
      return false;
    const unsigned source = from_client ? 2 : 1, destination = from_client ? 1 : 2;
    return p[12] == 10 && p[13] == 8 && p[14] == 0 && p[15] == source &&
           p[16] == 10 && p[17] == 8 && p[18] == 0 && p[19] == destination;
  }
}
