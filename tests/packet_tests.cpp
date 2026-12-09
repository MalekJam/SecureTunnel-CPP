#include "securetunnel/packet.hpp"
#include <array>
#include <iostream>
int main()
{
  std::array<std::uint8_t, 20> p{};
  p[0] = 0x45;
  p[3] = 20;
  p[12] = 10;
  p[13] = 8;
  p[15] = 2;
  p[16] = 10;
  p[17] = 8;
  p[19] = 1;
  if (!st::allowed_ipv4(p, true) || st::allowed_ipv4(p, false))
    return 1;
  p[3] = 19;
  if (st::valid_ipv4(p))
    return 2;
  p[3] = 20;
  p[0] = 0x46;
  if (st::valid_ipv4(p))
    return 3;
  p[0] = 0x65;
  if (st::valid_ipv4(p))
    return 4;
  p[0] = 0x45;
  p[15] = 9;
  if (st::allowed_ipv4(p, true))
    return 5;
  if (st::valid_ipv4(std::span<const std::uint8_t>{}))
    return 6;
  std::cout << "packet checks passed\n";
}
