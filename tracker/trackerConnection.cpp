#include "tracker.h"
#include <iostream>
#include <fcntl.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <cstring>

using namespace std;

bool extractTrackerInfo(const string &tracker_info, string &currTrackerIP, int &currTrackerPort) {
    int fd = open(tracker_info.c_str(), O_RDONLY);
    if (fd < 0) { perror("open failed"); return false; }

    char buf[256];
    memset(buf, 0, sizeof(buf));
    int n = read(fd, buf, sizeof(buf) - 1);
    if (n < 0) { perror("read failed"); close(fd); return false; }
    buf[n] = '\0';
    close(fd);

    char ip_c[64];
    int port = 0;
    if (sscanf(buf, "%63s %d", ip_c, &port) != 2) {
        cerr << "Error parsing tracker info. Expected: <ip> <port>" << endl;
        return false;
    }

    currTrackerIP = string(ip_c);
    currTrackerPort = port;
    return true;
}

int startTrackerServer(const string &ip, int port) {
    int listenSocket = socket(AF_INET, SOCK_STREAM, 0);
    if (listenSocket < 0) { perror("server socket creation failed"); exit(EXIT_FAILURE); }

    sockaddr_in serveraddr{};
    serveraddr.sin_family = AF_INET;
    serveraddr.sin_port = htons(port);
    inet_pton(AF_INET, ip.c_str(), &serveraddr.sin_addr);

    int opt = 1;
    setsockopt(listenSocket, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    if (::bind(listenSocket, (struct sockaddr*)&serveraddr, sizeof(serveraddr)) < 0) {
        perror("bind failed"); close(listenSocket); exit(EXIT_FAILURE);
    }
    if (listen(listenSocket, SOMAXCONN) < 0) {
        perror("listen failed"); close(listenSocket); exit(EXIT_FAILURE);
    }

    cout << "Tracker listening on " << ip << ":" << port << "..." << endl;
    return listenSocket;
}
