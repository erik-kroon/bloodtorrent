// What the engine asks of any Unix, and Blood's std does not have: the owner-only socket, the room on a disk, the address that
// a peer on the local network sees, which network interfaces there are, who is at the other end of a connection, a child's process
// group, and memory that is given back.
// macOS and Linux compile the same file.

#include <ifaddrs.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <fcntl.h>
#include <net/if.h>
#include <netinet/in.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/types.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <sys/mman.h>

// Probe this computer's exact local LAN IPv4 interface that routes to peer_ip (sends ZERO packets!).
int32_t cast_local_ipv4_for(const uint8_t *peer_bytes, uint64_t peer_len, uint8_t *out_buf, uint64_t out_cap) {
    if (!peer_bytes || peer_len == 0 || peer_len >= 64 || !out_buf || out_cap < 16) return -1;
    char peer_ip[64];
    memcpy(peer_ip, peer_bytes, (size_t)peer_len);
    peer_ip[peer_len] = '\0';
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    if (s < 0) return -1;

    struct sockaddr_in dst;
    memset(&dst, 0, sizeof(dst));
    dst.sin_family = AF_INET;
    dst.sin_port = htons(8009);
    if (inet_pton(AF_INET, peer_ip, &dst.sin_addr) != 1) {
        close(s);
        return -1;
    }
    if (connect(s, (struct sockaddr *)&dst, sizeof(dst)) != 0) {
        close(s);
        return -1;
    }
    struct sockaddr_in local;
    socklen_t llen = sizeof(local);
    if (getsockname(s, (struct sockaddr *)&local, &llen) != 0) {
        close(s);
        return -1;
    }
    close(s);

    char tmp[INET_ADDRSTRLEN];
    if (!inet_ntop(AF_INET, &local.sin_addr, tmp, sizeof(tmp))) return -1;
    size_t n = strlen(tmp);
    if (n >= out_cap) return -1;
    memcpy(out_buf, tmp, n);
    return (int32_t)n;
}

// Every network interface that is up and has an IPv4 address, one on each line: its number, its name, that address, and 1 when it is a
// tunnel or 0. One whose other end is gone does not count as up. Says how many bytes that is, or -1.
int32_t iface_list(uint8_t *out, uint64_t cap) {
    struct ifaddrs *all = NULL;
    if (!out || getifaddrs(&all) != 0) return -1;
    size_t n = 0;
    for (struct ifaddrs *a = all; a; a = a->ifa_next) {
        if (!a->ifa_addr || a->ifa_addr->sa_family != AF_INET) continue;
        if (!(a->ifa_flags & IFF_UP) || !(a->ifa_flags & IFF_RUNNING)) continue;
        char ip[INET_ADDRSTRLEN], line[128];
        unsigned index = if_nametoindex(a->ifa_name);
        if (!index || !inet_ntop(AF_INET, &((struct sockaddr_in *)a->ifa_addr)->sin_addr, ip, sizeof(ip))) continue;
        int tunnel = (a->ifa_flags & IFF_POINTOPOINT) && !(a->ifa_flags & IFF_LOOPBACK);
        int len = snprintf(line, sizeof(line), "%u %s %s %d\n", index, a->ifa_name, ip, tunnel);
        if (len <= 0 || (size_t)len >= sizeof(line) || n + (size_t)len > cap) continue;
        memcpy(out + n, line, (size_t)len);
        n += (size_t)len;
    }
    freeifaddrs(all);
    return (int32_t)n;
}

// Available disk space in bytes on the volume containing `path` (0 on error).
uint64_t cast_disk_free_bytes(const uint8_t *path_bytes, uint64_t path_len) {
    if (!path_bytes || path_len == 0 || path_len >= 4095) return 0;
    char path[4096];
    memcpy(path, path_bytes, (size_t)path_len);
    path[path_len] = '\0';
    struct statvfs sv;
    if (statvfs(path, &sv) != 0) return 0;
    return (uint64_t)sv.f_bavail * (uint64_t)sv.f_frsize;
}

// --- Owner-only Unix domain socket IPC (0600, zero open localhost TCP ports!) ---

int32_t unix_listen(const uint8_t *path_bytes, uint64_t path_len) {
    struct sockaddr_un addr;
    if (!path_bytes || path_len == 0 || path_len >= sizeof(addr.sun_path)) return -1;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    memcpy(addr.sun_path, path_bytes, (size_t)path_len);
    addr.sun_path[path_len] = '\0';

    unlink(addr.sun_path);
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) return -1;

    mode_t old_umask = umask(0077);
    int rc = bind(fd, (struct sockaddr *)&addr, sizeof(addr));
    umask(old_umask);
    if (rc != 0) {
        close(fd);
        return -1;
    }
    chmod(addr.sun_path, 0600);
    if (listen(fd, 64) != 0) {
        close(fd);
        unlink(addr.sun_path);
        return -1;
    }
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags >= 0) fcntl(fd, F_SETFL, flags | O_NONBLOCK);
    fcntl(fd, F_SETFD, FD_CLOEXEC);
    return (int32_t)fd;
}

int32_t unix_accept_nb(int32_t lfd) {
    if (lfd < 0) return -1;
    int cfd = accept(lfd, NULL, NULL);
    if (cfd < 0) return -1;
    int flags = fcntl(cfd, F_GETFL, 0);
    if (flags >= 0) fcntl(cfd, F_SETFL, flags & ~O_NONBLOCK);
    fcntl(cfd, F_SETFD, FD_CLOEXEC);
    return (int32_t)cfd;
}

int32_t unix_connect(const uint8_t *path_bytes, uint64_t path_len) {
    struct sockaddr_un addr;
    if (!path_bytes || path_len == 0 || path_len >= sizeof(addr.sun_path)) return -1;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    memcpy(addr.sun_path, path_bytes, (size_t)path_len);
    addr.sun_path[path_len] = '\0';

    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(fd);
        return -1;
    }
    fcntl(fd, F_SETFD, FD_CLOEXEC);
    return (int32_t)fd;
}

// Terminate a background ffmpeg process group cleanly and reap if direct child.
void cast_kill_pgroup(int32_t pid) {
    if (pid <= 1) return;
    kill(-pid, SIGTERM);
    kill(pid, SIGTERM);
    (void)waitpid(pid, NULL, WNOHANG);
}

// Return 1 if `pid` is still running, 0 if exited/gone (reaping zombie if direct child).
int32_t cast_pid_alive(int32_t pid) {
    if (pid <= 1) return 0;
    int st = 0;
    pid_t w = waitpid(pid, &st, WNOHANG);
    if (w == pid) return 0;
    return (kill(pid, 0) == 0) ? 1 : 0;
}

// Hand the pages of a buffer that has room for `room` bytes back to the system, right before it is freed: malloc keeps blocks as
// large as a piece for itself, and sometimes for good. What was in it is lost, and it can still be written to and freed as ever.
void memory_give_back(const uint8_t *buf, uint64_t len, uint64_t room) {
    uintptr_t page = (uintptr_t)sysconf(_SC_PAGESIZE);
    uintptr_t from = ((uintptr_t)buf + page - 1) & ~(page - 1), to = ((uintptr_t)buf + room) & ~(page - 1);
    if (!buf || room < len || to <= from) return;
#if defined(__APPLE__)
    madvise((void *)from, to - from, MADV_FREE_REUSABLE);
#else
    madvise((void *)from, to - from, MADV_DONTNEED);
#endif
}

// The IPv4 address and port at the other end of a connected TCP socket, as (ip << 16) | port in host order, or 0 when it has none.
uint64_t tcp_peer_v4(int32_t fd) {
    struct sockaddr_in addr;
    socklen_t len = sizeof(addr);
    memset(&addr, 0, sizeof(addr));
    if (fd < 0 || getpeername(fd, (struct sockaddr *)&addr, &len) != 0 || addr.sin_family != AF_INET) return 0;
    return ((uint64_t)ntohl(addr.sin_addr.s_addr) << 16) | (uint64_t)ntohs(addr.sin_port);
}
