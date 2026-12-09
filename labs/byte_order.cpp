#include <winsock2.h>

#include <bit>
#include <cstdint>
#include <iomanip>
#include <iostream>
#include <span>

template <typename T>
void printBytes(const T &value)
{
  const auto bytes = std::as_bytes(
      std::span<const T>{&value, 1});
  for (const auto byte : bytes)
  {
    std::cout
        << std::hex
        << std::setw(2)
        << std::setfill('0')
        << std::to_integer<unsigned int>(byte)
        << ' ';
  }
  std::cout << std::dec << '\n';
}

int main()
{
  if constexpr (
      std::endian::native == std::endian::little)
  {
    std::cout << "System: Little-endian\n";
  }
  else if constexpr (
      std::endian::native == std::endian::big)
  {
    std::cout << "System: Big-endian\n";
  }
  else
  {
    std::cout << "System: Mixed-endian\n";
  }
  constexpr std::uint16_t hostPort = 55000;

  const std::uint16_t networkPort = htons(hostPort);

  std::cout << "\nHost port: "
            << hostPort << '\n';

  std::cout << "Host memory bytes: ";
  printBytes(hostPort);

  std::cout << "Network memory bytes: ";
  printBytes(networkPort);

  std::cout << "Restored port: "
            << ntohs(networkPort) << '\n';

  constexpr std::uint32_t hostValue = 0x12345678;
  const std::uint32_t networkValue = htonl(hostValue);

  std::cout << "\n32-bit host bytes: ";
  printBytes(hostValue);

  std::cout << "32-bit network bytes: ";
  printBytes(networkValue);

  return 0;
}
