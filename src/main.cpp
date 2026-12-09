#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <sys/socket.h>
#include <unistd.h>
#include <fcntl.h>
#endif
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/x509v3.h>
#include "securetunnel/packet.hpp"
#include "securetunnel/tunnel.hpp"
#include <algorithm>
#include <array>
#include <chrono>
#include <csignal>
#include <iostream>
#include <memory>
#include <stdexcept>
#include <string>
#include <thread>
#include <limits>
namespace
{
  using namespace std::chrono_literals;
  volatile std::sig_atomic_t running = 1;
  void stop(int) { running = 0; }
  void require(bool ok, const char *message)
  {
    if (!ok)
    {
      ERR_print_errors_fp(stderr);
      throw std::runtime_error(message);
    }
  }
#ifdef _WIN32
  using Handle = SOCKET;
  constexpr Handle invalid = INVALID_SOCKET;
  struct Network
  {
    Network()
    {
      WSADATA d{};
      if (WSAStartup(MAKEWORD(2, 2), &d))
        throw std::runtime_error("WSAStartup failed");
    }
    ~Network() { WSACleanup(); }
  };
  void close_socket(Handle h) { closesocket(h); }
#else
  using Handle = int;
  constexpr Handle invalid = -1;
  struct Network
  {
  };
  void close_socket(Handle h) { ::close(h); }
#endif
  struct Socket
  {
    Handle h = ::socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    Socket() { require(h != invalid, "socket failed"); }
    ~Socket() { close_socket(h); }
    Socket(const Socket &) = delete;
    Socket &operator=(const Socket &) = delete;
    void nonblock()
    {
#ifdef _WIN32
      u_long flag = 1;
      require(ioctlsocket(h, FIONBIO, &flag) == 0, "nonblocking failed");
#else
      require(fcntl(h, F_SETFL, O_NONBLOCK) == 0, "nonblocking failed");
#endif
    }
  };
  unsigned port(const std::string &s)
  {
    std::size_t n = 0;
    auto p = std::stoul(s, &n);
    if (n != s.size() || p == 0 || p > 65535)
      throw std::runtime_error("invalid port");
    return static_cast<unsigned>(p);
  }
  sockaddr_in endpoint(const char *ip, const char *p)
  {
    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_port = htons(static_cast<unsigned short>(port(p)));
    require(inet_pton(AF_INET, ip, &a.sin_addr) == 1, "invalid IPv4 address");
    return a;
  }
  using Ctx = std::unique_ptr<SSL_CTX, decltype(&SSL_CTX_free)>;
  using Session = std::unique_ptr<SSL, decltype(&SSL_free)>;
  using Address = std::unique_ptr<BIO_ADDR, decltype(&BIO_ADDR_free)>;
  int retry(SSL *s, int r)
  {
    int e = SSL_get_error(s, r);
    if (e == SSL_ERROR_WANT_READ || e == SSL_ERROR_WANT_WRITE)
      return e;
    if (e == SSL_ERROR_ZERO_RETURN)
      throw std::runtime_error("peer closed session");
    ERR_print_errors_fp(stderr);
    throw std::runtime_error("DTLS operation failed: " + std::to_string(e));
  }
  void tick(SSL *s)
  {
    require(DTLSv1_handle_timeout(s) >= 0, "DTLS retransmission failed");
    std::this_thread::sleep_for(2ms);
  }
  void handshake(SSL *s)
  {
    auto until = std::chrono::steady_clock::now() + 20s;
    while (running && std::chrono::steady_clock::now() < until)
    {
      ERR_clear_error();
      int r = SSL_do_handshake(s);
      if (r == 1)
        return;
      retry(s, r);
      tick(s);
    }
    throw std::runtime_error("handshake interrupted or timed out");
  }
  void write_record(SSL *s, std::span<const std::uint8_t> p)
  {
    auto until = std::chrono::steady_clock::now() + 3s;
    while (running && std::chrono::steady_clock::now() < until)
    {
      ERR_clear_error();
      int r = SSL_write(s, p.data(), static_cast<int>(p.size()));
      if (r > 0)
      {
        require(static_cast<std::size_t>(r) == p.size(), "partial DTLS record");
        return;
      }
      retry(s, r);
      tick(s);
    }
    throw std::runtime_error("write timed out");
  }
  void probe(SSL *s, bool server)
  {
    constexpr std::array<std::uint8_t, 5> msg{'p', 'r', 'o', 'b', 'e'};
    std::array<std::uint8_t, 2048> b{};
    if (!server)
      write_record(s, msg);
    auto until = std::chrono::steady_clock::now() + 5s;
    while (running && std::chrono::steady_clock::now() < until)
    {
      ERR_clear_error();
      int r = SSL_read(s, b.data(), static_cast<int>(b.size()));
      if (r > 0)
      {
        require(r == static_cast<int>(msg.size()) && std::equal(msg.begin(), msg.end(), b.begin()), "unexpected probe");
        if (server)
          write_record(s, msg);
        std::cout << "PROBE OK\n";
        return;
      }
      retry(s, r);
      tick(s);
    }
    throw std::runtime_error("probe timed out");
  }
  void forward(SSL *s, bool server, const char *name)
  {
    auto tun = st::make_tunnel(name);
    std::cout << "Adapter ready: " << name << "; configure IPv4 and MTU now.\n"
              << std::flush;
    std::array<std::uint8_t, 16384> b{};
    while (running)
    {
      auto p = tun->receive();
      if (st::allowed_ipv4(p, !server))
        write_record(s, p);
      ERR_clear_error();
      int r = SSL_read(s, b.data(), static_cast<int>(b.size()));
      if (r > 0)
      {
        std::span<const std::uint8_t> packet(b.data(), static_cast<std::size_t>(r));
        if (st::allowed_ipv4(packet, server))
          tun->inject(packet);
      }
      else
      {
        int e = retry(s, r);
        if (e == SSL_ERROR_WANT_WRITE)
          throw std::runtime_error("unexpected read/write retry; restart session");
      }
      tick(s);
    }
  }
}
int main(int argc, char **argv)
{
  try
  {
    if (argc != 11)
    {
      std::cerr << "Usage: securetunnel client|server probe|tun LOCAL_IP LOCAL_PORT PEER_IP PEER_PORT CA.pem CERT.pem KEY.pem ADAPTER\n";
      return 2;
    }
    const std::string role = argv[1], mode = argv[2];
    require(role == "client" || role == "server", "invalid role");
    require(mode == "probe" || mode == "tun", "invalid mode");
    bool server = role == "server";
    std::signal(SIGINT, stop);
    std::signal(SIGTERM, stop);
    [[maybe_unused]] Network network;
    auto local = endpoint(argv[3], argv[4]), peer = endpoint(argv[5], argv[6]);
    Socket sock;
#ifdef _WIN32
    BOOL exclusive = TRUE;
    require(setsockopt(sock.h, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, reinterpret_cast<const char *>(&exclusive), sizeof(exclusive)) == 0, "exclusive bind failed");
#endif
    require(bind(sock.h, reinterpret_cast<const sockaddr *>(&local), sizeof(local)) == 0, "bind failed");
    require(connect(sock.h, reinterpret_cast<const sockaddr *>(&peer), sizeof(peer)) == 0, "UDP connect failed");
    sock.nonblock();
    Ctx ctx(SSL_CTX_new(DTLS_method()), SSL_CTX_free);
    require(bool(ctx), "context failed");
    require(SSL_CTX_set_min_proto_version(ctx.get(), DTLS1_2_VERSION) == 1 && SSL_CTX_set_max_proto_version(ctx.get(), DTLS1_2_VERSION) == 1, "DTLS 1.2 unavailable");
    require(SSL_CTX_set_cipher_list(ctx.get(), "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384") == 1, "cipher configuration failed");
    SSL_CTX_set_options(ctx.get(), SSL_OP_NO_RENEGOTIATION | SSL_OP_NO_TICKET);
    SSL_CTX_set_session_cache_mode(ctx.get(), SSL_SESS_CACHE_OFF);
    SSL_CTX_set_verify(ctx.get(), SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, nullptr);
    require(SSL_CTX_load_verify_locations(ctx.get(), argv[7], nullptr) == 1, "CA load failed");
    require(SSL_CTX_use_certificate_chain_file(ctx.get(), argv[8]) == 1, "certificate load failed");
    require(SSL_CTX_use_PrivateKey_file(ctx.get(), argv[9], SSL_FILETYPE_PEM) == 1 && SSL_CTX_check_private_key(ctx.get()) == 1, "key load/match failed");
    Session s(SSL_new(ctx.get()), SSL_free);
    require(bool(s), "SSL allocation failed");
    auto param = SSL_get0_param(s.get());
    X509_VERIFY_PARAM_set_hostflags(param, X509_CHECK_FLAG_NEVER_CHECK_SUBJECT | X509_CHECK_FLAG_NO_WILDCARDS);
    require(X509_VERIFY_PARAM_set1_host(param, server ? "client.securetunnel.test" : "server.securetunnel.test", 0) == 1, "peer identity setup failed");
    require(static_cast<unsigned long long>(sock.h) <= static_cast<unsigned long long>(std::numeric_limits<int>::max()), "socket handle too large for OpenSSL BIO");
    Address addr(BIO_ADDR_new(), BIO_ADDR_free);
    require(bool(addr) && BIO_ADDR_rawmake(addr.get(), AF_INET, &peer.sin_addr, sizeof(peer.sin_addr), peer.sin_port) == 1, "BIO address failed");
    BIO *bio = BIO_new_dgram(static_cast<int>(sock.h), BIO_NOCLOSE);
    require(bio != nullptr, "BIO failed");
    SSL_set_bio(s.get(), bio, bio);
    require(BIO_ctrl_set_connected(bio, addr.get()) == 1, "BIO peer failed");
    SSL_set_options(s.get(), SSL_OP_NO_QUERY_MTU);
    require(SSL_set_mtu(s.get(), 1252) > 0, "MTU setup failed");
    if (server)
      SSL_set_accept_state(s.get());
    else
      SSL_set_connect_state(s.get());
    std::cout << "Waiting for authenticated peer...\n"
              << std::flush;
    handshake(s.get());
    require(SSL_get_verify_result(s.get()) == X509_V_OK, "peer verification failed");
    require(DTLS_get_data_mtu(s.get()) >= st::tunnel_mtu, "negotiated record MTU too small");
    std::cout << "Authenticated: " << SSL_get_version(s.get()) << " / " << SSL_get_cipher(s.get()) << '\n'
              << std::flush;
    if (mode == "probe")
      probe(s.get(), server);
    else
      forward(s.get(), server, argv[10]);
    SSL_shutdown(s.get());
    return 0;
  }
  catch (const std::exception &e)
  {
    std::cerr << "ERROR: " << e.what() << '\n';
    return 1;
  }
}
