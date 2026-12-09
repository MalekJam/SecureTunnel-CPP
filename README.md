# SecureTunnel-CPP

A lightweight VPN project in C++20 focused on network programming, secure communication and modern C++ practices.

The goal of this project is to understand how VPNs work, from UDP socket communication to encrypted IP packet tunneling using virtual network interfaces.

## Features

- UDP client/server communication
- RAII and resource management
- IPv4 packet processing and validation
- Wintun virtual network interface
- DTLS encryption using OpenSSL
- Certificate-based authentication
- Automated tests

## Technologies

C++20, STL, Winsock2, Wintun, OpenSSL, CMake, GDB and GitHub Actions.

## Build

```bash
cmake -S . -B build -G Ninja
cmake --build build
```

## Testing

```bash
ctest --test-dir build --output-on-failure
```

## Project Status

The core functionality has passed initial automated tests. Full Windows VPN tunneling still requires end-to-end testing.

This is a personal educational project focused on systems programming, networking and cybersecurity. It is not intended for production use.