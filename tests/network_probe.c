/* Local-only firewall acceptance probe. Never contacts public addresses. */
#include <arpa/inet.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

int main(int argc, char **argv) {
    if (argc != 4) return 64;
    int ipv6 = strcmp(argv[1], "ipv6") == 0;
    int udp = strcmp(argv[2], "udp") == 0;
    int port = atoi(argv[3]);
    if (port < 1024 || port > 65535) return 64;
    int fd = socket(ipv6 ? AF_INET6 : AF_INET, udp ? SOCK_DGRAM : SOCK_STREAM, 0);
    if (fd < 0) return 65;
    struct timeval timeout = {.tv_sec = 2};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout));
    int result;
    if (ipv6) {
        struct sockaddr_in6 target = {0};
        target.sin6_family = AF_INET6;
        target.sin6_port = htons(port);
        inet_pton(AF_INET6, "::1", &target.sin6_addr);
        result = connect(fd, (struct sockaddr *)&target, sizeof(target));
    } else {
        struct sockaddr_in target = {0};
        target.sin_family = AF_INET;
        target.sin_port = htons(port);
        inet_pton(AF_INET, "127.0.0.1", &target.sin_addr);
        result = connect(fd, (struct sockaddr *)&target, sizeof(target));
    }
    if (result == 0) {
        result = send(fd, "guard-probe", 11, 0) == 11 ? 0 : -1;
    }
    printf("{\"connected_or_sent\":%s,\"errno\":%d}\n",
           result == 0 ? "true" : "false", result == 0 ? 0 : errno);
    close(fd);
    return result == 0 ? 0 : 1;
}
