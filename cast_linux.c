// Television on Linux: the encrypted line to a Chromecast, by libcurl, and what the devices of the network answer to a question.
// What they answer is read in mdns.blood, and not here. `cast_tls.c` is the same for macOS.

#include <arpa/inet.h>
#include <curl/curl.h>
#include <errno.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define MAX_CAST_CONNS 16
#define AT_ONCE        16384

// A connection and what has arrived on it. libcurl takes one thread at a time, so its lock is held for each step, and never while
// somebody waits.
typedef struct {
    CURL *curl;
    curl_socket_t fd;
    int32_t refs; // guarded by g_lines_lock: the table, and each caller
    pthread_mutex_t mu; // guards everything below, and curl
    uint8_t *bytes;
    size_t len;
    size_t cap;
    bool ended; // nothing comes any more
} CastLine;

static pthread_mutex_t g_lines_lock = PTHREAD_MUTEX_INITIALIZER;
static CastLine *g_lines[MAX_CAST_CONNS];
static pthread_once_t g_curl_once = PTHREAD_ONCE_INIT;

static void wake_curl(void) { curl_global_init(CURL_GLOBAL_DEFAULT); }

static int64_t now_ms(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (int64_t)t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

// Waits until something can be done on `fd`, at most until `deadline`. False when the time is over.
static bool wait_for(int fd, short what, int64_t deadline) {
    for (;;) {
        int64_t left = deadline - now_ms();
        if (left <= 0) return false;
        struct pollfd p = { .fd = fd, .events = what };
        int n = poll(&p, 1, (int)left);
        if (n > 0) return true;
        if (n < 0 && errno != EINTR) return false;
    }
}

static void line_release(CastLine *line) {
    pthread_mutex_lock(&g_lines_lock);
    int32_t left = --line->refs;
    pthread_mutex_unlock(&g_lines_lock);
    if (left > 0) return;
    curl_easy_cleanup(line->curl);
    pthread_mutex_destroy(&line->mu);
    free(line->bytes);
    free(line);
}

static CastLine *line_get(int32_t handle) {
    if (handle <= 0 || handle > MAX_CAST_CONNS) return NULL;
    pthread_mutex_lock(&g_lines_lock);
    CastLine *line = g_lines[handle - 1];
    if (line) line->refs++;
    pthread_mutex_unlock(&g_lines_lock);
    return line;
}

// Open a TLS connection to `host:port`. A television signs its certificate itself, so nobody can say more of it than that it is there.
int32_t cast_tls_connect(const uint8_t *host_bytes, uint64_t host_len, uint16_t port, int32_t timeout_ms) {
    if (!host_bytes || host_len == 0 || host_len >= 64 || port == 0) return -1;
    char host[64], url[96];
    struct in_addr ip;
    memcpy(host, host_bytes, (size_t)host_len);
    host[host_len] = '\0';
    // An address and nothing else, since it goes into another one.
    if (inet_pton(AF_INET, host, &ip) != 1) return -1;
    snprintf(url, sizeof(url), "https://%s:%u/", host, (unsigned)port);
    pthread_once(&g_curl_once, wake_curl);

    CastLine *line = calloc(1, sizeof(*line));
    if (!line) return -1;
    line->refs = 1;
    pthread_mutex_init(&line->mu, NULL);
    line->curl = curl_easy_init();
    if (!line->curl) { line_release(line); return -1; }
    curl_easy_setopt(line->curl, CURLOPT_URL, url);
    curl_easy_setopt(line->curl, CURLOPT_CONNECT_ONLY, 1L);
    curl_easy_setopt(line->curl, CURLOPT_SSL_VERIFYPEER, 0L);
    curl_easy_setopt(line->curl, CURLOPT_SSL_VERIFYHOST, 0L);
    curl_easy_setopt(line->curl, CURLOPT_SSL_ENABLE_ALPN, 0L);
    curl_easy_setopt(line->curl, CURLOPT_PROXY, "");
    curl_easy_setopt(line->curl, CURLOPT_NOSIGNAL, 1L);
    curl_easy_setopt(line->curl, CURLOPT_CONNECTTIMEOUT_MS, (long)(timeout_ms > 0 ? timeout_ms : 5000));
    if (curl_easy_perform(line->curl) != CURLE_OK || curl_easy_getinfo(line->curl, CURLINFO_ACTIVESOCKET, &line->fd) != CURLE_OK ||
        line->fd == CURL_SOCKET_BAD) {
        line_release(line);
        return -1;
    }
    pthread_mutex_lock(&g_lines_lock);
    int32_t handle = -1;
    for (int i = 0; i < MAX_CAST_CONNS && handle < 0; i++) {
        if (!g_lines[i]) { g_lines[i] = line; handle = i + 1; }
    }
    pthread_mutex_unlock(&g_lines_lock);
    if (handle < 0) line_release(line);
    return handle;
}

int32_t cast_tls_send(int32_t handle, const uint8_t *buf, uint64_t len, int32_t timeout_ms) {
    if (!buf || len == 0) return 0;
    CastLine *line = line_get(handle);
    if (!line) return -1;
    int64_t deadline = now_ms() + (timeout_ms > 0 ? timeout_ms : 5000);
    size_t at = 0;
    while (at < len) {
        size_t sent = 0;
        pthread_mutex_lock(&line->mu);
        CURLcode said = line->ended ? CURLE_SEND_ERROR : curl_easy_send(line->curl, buf + at, (size_t)len - at, &sent);
        pthread_mutex_unlock(&line->mu);
        at += sent;
        if (said == CURLE_AGAIN) { if (!wait_for(line->fd, POLLOUT, deadline)) break; }
        else if (said != CURLE_OK) break;
    }
    line_release(line);
    return at == len ? 0 : -1;
}

// Takes what has arrived. False when nothing is there now.
static bool line_read(CastLine *line) {
    if (line->ended) return false;
    if (line->cap - line->len < AT_ONCE) {
        uint8_t *more = realloc(line->bytes, line->cap + 4 * AT_ONCE);
        if (!more) { line->ended = true; return false; }
        line->bytes = more;
        line->cap += 4 * AT_ONCE;
    }
    size_t got = 0;
    CURLcode said = curl_easy_recv(line->curl, line->bytes + line->len, AT_ONCE, &got);
    if (said == CURLE_AGAIN) return false;
    if (said != CURLE_OK || got == 0) { line->ended = true; return false; }
    line->len += got;
    return true;
}

// Read one whole message (4 bytes that say how long it is, and then that many) into `buf`. How long it is, 0 when none came in time,
// and -1 when the line is gone.
int32_t cast_tls_recv_message(int32_t handle, uint8_t *buf, uint64_t cap, int32_t timeout_ms) {
    if (!buf || cap == 0 || cap > 16777216ULL) return -1;
    CastLine *line = line_get(handle);
    if (!line) return -1;
    int64_t deadline = now_ms() + (timeout_ms > 0 ? timeout_ms : 5000);
    int32_t result = 0;
    for (;;) {
        pthread_mutex_lock(&line->mu);
        bool more = line_read(line);
        if (line->len >= 4) {
            size_t size = ((size_t)line->bytes[0] << 24) | ((size_t)line->bytes[1] << 16) | ((size_t)line->bytes[2] << 8) | (size_t)line->bytes[3];
            if (size == 0 || size > cap) {
                // Nobody can tell where the message after this one begins.
                line->ended = true;
                line->len = 0;
            } else if (line->len >= 4 + size) {
                memcpy(buf, line->bytes + 4, size);
                line->len -= 4 + size;
                memmove(line->bytes, line->bytes + 4 + size, line->len);
                result = (int32_t)size;
            }
        }
        if (result == 0 && line->ended) result = -1;
        pthread_mutex_unlock(&line->mu);
        if (result != 0) break;
        if (!more && !wait_for(line->fd, POLLIN, deadline)) break;
    }
    line_release(line);
    return result;
}

void cast_tls_close(int32_t handle) {
    if (handle <= 0 || handle > MAX_CAST_CONNS) return;
    pthread_mutex_lock(&g_lines_lock);
    CastLine *line = g_lines[handle - 1];
    g_lines[handle - 1] = NULL;
    pthread_mutex_unlock(&g_lines_lock);
    if (!line) return;
    // Whoever still waits on it hears that it is over.
    shutdown(line->fd, SHUT_RDWR);
    line_release(line);
}

// --- Asking the network (multicast DNS) ---

#define MOST_NETS 16

// Ask every network this computer is in, twice, and gather what is answered until the time is over: for each answer two bytes that say
// how long it is, four with the address it came from, and then the answer. How many bytes that is in all.
int32_t cast_ask_network(const uint8_t *question, uint64_t question_len, uint8_t *out, uint64_t cap, int32_t timeout_ms) {
    if (!question || question_len == 0 || question_len > 512 || !out) return -1;
    struct ifaddrs *all = NULL;
    unsigned nets[MOST_NETS];
    int count = 0;
    if (getifaddrs(&all) != 0) return -1;
    for (struct ifaddrs *a = all; a && count < MOST_NETS; a = a->ifa_next) {
        if (!a->ifa_addr || a->ifa_addr->sa_family != AF_INET) continue;
        if (!(a->ifa_flags & IFF_UP) || !(a->ifa_flags & IFF_MULTICAST) || (a->ifa_flags & IFF_LOOPBACK)) continue;
        unsigned index = if_nametoindex(a->ifa_name);
        bool known = index == 0;
        for (int i = 0; i < count; i++) known = known || nets[i] == index;
        if (!known) nets[count++] = index;
    }
    freeifaddrs(all);
    if (count == 0) return 0;

    int s = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (s < 0) return -1;
    int yes = 1, far = 255;
    struct sockaddr_in here = { .sin_family = AF_INET, .sin_port = htons(5353) }, group = here;
    inet_pton(AF_INET, "224.0.0.251", &group.sin_addr);
    // At the port that such answers go to, beside whoever else listens there, since a firewall mostly lets them in only there.
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
    if (bind(s, (struct sockaddr *)&here, sizeof(here)) != 0) {
        here.sin_port = 0;
        if (bind(s, (struct sockaddr *)&here, sizeof(here)) != 0) { close(s); return -1; }
    }
    setsockopt(s, IPPROTO_IP, IP_MULTICAST_TTL, &far, sizeof(far));
    for (int i = 0; i < count; i++) {
        struct ip_mreqn in = { .imr_multiaddr = group.sin_addr, .imr_ifindex = (int)nets[i] };
        setsockopt(s, IPPROTO_IP, IP_ADD_MEMBERSHIP, &in, sizeof(in));
    }
    int64_t begun = now_ms(), deadline = begun + timeout_ms;
    int asked = 0;
    size_t len = 0;
    while (now_ms() < deadline) {
        // One that was asleep, or whose answer got lost, hears the second question.
        if (asked < 2 && now_ms() >= begun + asked * (int64_t)timeout_ms / 3) {
            for (int i = 0; i < count; i++) {
                struct ip_mreqn from = { .imr_ifindex = (int)nets[i] };
                setsockopt(s, IPPROTO_IP, IP_MULTICAST_IF, &from, sizeof(from));
                (void)!sendto(s, question, (size_t)question_len, 0, (struct sockaddr *)&group, sizeof(group));
            }
            asked++;
        }
        int64_t next = asked < 2 ? begun + timeout_ms / 3 : deadline;
        if (!wait_for(s, POLLIN, next < deadline ? next : deadline)) continue;
        uint8_t answer[9000];
        struct sockaddr_in who;
        socklen_t who_len = sizeof(who);
        ssize_t n = recvfrom(s, answer, sizeof(answer), 0, (struct sockaddr *)&who, &who_len);
        if (n < 12 || len + 6 + (size_t)n > cap) continue;
        out[len] = (uint8_t)(n >> 8);
        out[len + 1] = (uint8_t)n;
        memcpy(out + len + 2, &who.sin_addr, 4);
        memcpy(out + len + 6, answer, (size_t)n);
        len += 6 + (size_t)n;
    }
    close(s);
    return (int32_t)len;
}
