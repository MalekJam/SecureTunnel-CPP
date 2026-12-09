#include "securetunnel/tunnel.hpp"
#include "securetunnel/packet.hpp"
#include <stdexcept>
#include <iostream>
#include <cstring>
#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <filesystem>
namespace
{
  struct Library
  {
    HMODULE handle{};
    Library()
    {
      wchar_t path[32768]{};
      auto n = GetModuleFileNameW(nullptr, path, 32768);
      if (!n || n >= 32768)
        throw std::runtime_error("Cannot locate executable");
      auto dll = std::filesystem::path(path).parent_path() / L"wintun.dll";
      handle = LoadLibraryExW(dll.c_str(), nullptr, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32);
      if (!handle)
        throw std::runtime_error("Cannot load trusted wintun.dll beside executable");
    }
    ~Library() { FreeLibrary(handle); }
    template <class T>
    T get(const char *name)
    {
      auto p = GetProcAddress(handle, name);
      if (!p)
        throw std::runtime_error(name);
      return reinterpret_cast<T>(p);
    }
  };
  class WinTunnel final : public st::Tunnel
  {
    using Create = void *(WINAPI *)(LPCWSTR, LPCWSTR, const GUID *);
    using Close = void(WINAPI *)(void *);
    using Start = void *(WINAPI *)(void *, DWORD);
    using End = void(WINAPI *)(void *);
    using Receive = BYTE *(WINAPI *)(void *, DWORD *);
    using Release = void(WINAPI *)(void *, const BYTE *);
    using Allocate = BYTE *(WINAPI *)(void *, DWORD);
    using Send = void(WINAPI *)(void *, const BYTE *);
    Library lib;
    Create create = lib.get<Create>("WintunCreateAdapter");
    Close close = lib.get<Close>("WintunCloseAdapter");
    Start start = lib.get<Start>("WintunStartSession");
    End end = lib.get<End>("WintunEndSession");
    Receive recv = lib.get<Receive>("WintunReceivePacket");
    Release release = lib.get<Release>("WintunReleaseReceivePacket");
    Allocate allocate = lib.get<Allocate>("WintunAllocateSendPacket");
    Send send = lib.get<Send>("WintunSendPacket");
    void *adapter{};
    void *session{};

  public:
    explicit WinTunnel(const std::string &name)
    {
      std::wstring wide(name.begin(), name.end());
      adapter = create(wide.c_str(), L"SecureTunnel", nullptr);
      if (!adapter)
        throw std::runtime_error("WintunCreateAdapter failed; run elevated");
      session = start(adapter, 0x400000);
      if (!session)
      {
        close(adapter);
        throw std::runtime_error("WintunStartSession failed");
      }
    }
    ~WinTunnel() override
    {
      end(session);
      close(adapter);
    }
    std::vector<std::uint8_t> receive() override
    {
      DWORD size{};
      auto p = recv(session, &size);
      if (!p)
      {
        if (GetLastError() == ERROR_NO_MORE_ITEMS)
          return {};
        throw std::runtime_error("Wintun receive failed");
      }
      struct Guard
      {
        void *s;
        BYTE *p;
        Release f;
        ~Guard() { f(s, p); }
      } guard{session, p, release};
      if (size > st::tunnel_mtu)
        return {};
      return {p, p + size};
    }
    void inject(std::span<const std::uint8_t> p) override
    {
      auto dst = allocate(session, static_cast<DWORD>(p.size()));
      if (!dst)
      {
        if (GetLastError() == ERROR_BUFFER_OVERFLOW)
          return;
        throw std::runtime_error("Wintun send allocation failed");
      }
      std::memcpy(dst, p.data(), p.size());
      send(session, dst);
    }
  };
}
std::unique_ptr<st::Tunnel> st::make_tunnel(const std::string &name) { return std::make_unique<WinTunnel>(name); }
#else
std::unique_ptr<st::Tunnel> st::make_tunnel(const std::string &) { throw std::runtime_error("Virtual adapter is Windows-only; use probe mode here"); }
#endif
