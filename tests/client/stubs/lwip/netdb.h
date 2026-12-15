#pragma once
#include <netdb.h>
#include <arpa/inet.h>

inline hostent* TestHost(const char*) {
    static in_addr address{htonl(INADDR_LOOPBACK)};
    static char* addresses[]{reinterpret_cast<char*>(&address), nullptr};
    static hostent host{};
    host.h_addr_list = addresses;
    return &host;
}
#define gethostbyname TestHost
