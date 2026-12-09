#pragma once
#include <cstdint>
#include <memory>
#include <span>
#include <string>
#include <vector>
namespace st
{
  class Tunnel
  {
  public:
    virtual ~Tunnel() = default;
    virtual std::vector<std::uint8_t> receive() = 0;
    virtual void inject(std::span<const std::uint8_t>) = 0;
  };
  std::unique_ptr<Tunnel> make_tunnel(const std::string &name);
}
