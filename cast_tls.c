// Native macOS Network.framework TLS transport for Google Cast (CastV2),
// local LAN IPv4 route detection, and POSIX statvfs disk-space probe.
// Zero third-party dependencies: links only Apple system Network & Security frameworks.

#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/un.h>
#include <fcntl.h>
#include <signal.h>
#include <sys/wait.h>
#include <netinet/in.h>
#include <os/lock.h>
#include <pthread.h>
#include <time.h>
#include <dispatch/dispatch.h>
#include <Network/Network.h>
#include <Security/Security.h>
#include <dns_sd.h>
#include <poll.h>

#define MAX_CAST_CONNS 16

// A connection and what has arrived on it. Network.framework cannot take back a receive, so one that outlives its caller's
// time limit still completes later: its bytes go here, never into the caller's memory, and wait for the next caller.
typedef struct {
    nw_connection_t conn;
    int32_t refs;          // guarded by g_cast_lock: the table, each caller, and the receive that is under way
    pthread_mutex_t mu;    // guards everything below
    pthread_cond_t arrived;
    uint8_t *bytes;
    size_t len;
    size_t cap;
    bool receiving;        // at most one receive is under way
    bool ended;            // nothing comes any more
} CastLine;

static os_unfair_lock g_cast_lock = OS_UNFAIR_LOCK_INIT;
static CastLine *g_cast_lines[MAX_CAST_CONNS];
static dispatch_queue_t g_cast_queue = NULL;

static dispatch_queue_t cast_queue(void) {
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        g_cast_queue = dispatch_queue_create("ly.il.torr.cast.tls", DISPATCH_QUEUE_CONCURRENT);
    });
    return g_cast_queue;
}

static void cast_line_retain(CastLine *line) {
    os_unfair_lock_lock(&g_cast_lock);
    line->refs++;
    os_unfair_lock_unlock(&g_cast_lock);
}

static void cast_line_release(CastLine *line) {
    os_unfair_lock_lock(&g_cast_lock);
    int32_t left = --line->refs;
    os_unfair_lock_unlock(&g_cast_lock);
    if (left > 0) return;
    nw_release(line->conn);
    pthread_cond_destroy(&line->arrived);
    pthread_mutex_destroy(&line->mu);
    free(line->bytes);
    free(line);
}

int32_t cast_tls_connect(const uint8_t *host_bytes, uint64_t host_len, uint16_t port, int32_t timeout_ms) {
    if (!host_bytes || host_len == 0 || host_len >= 255 || port == 0) return -1;
    char host[256];
    memcpy(host, host_bytes, (size_t)host_len);
    host[host_len] = '\0';
    if (timeout_ms <= 0) timeout_ms = 5000;

    char port_str[16];
    snprintf(port_str, sizeof(port_str), "%u", (unsigned)port);

    nw_endpoint_t endpoint = nw_endpoint_create_host(host, port_str);
    if (!endpoint) return -1;

    dispatch_queue_t q = cast_queue();
    nw_parameters_t params = nw_parameters_create_secure_tcp(
        ^(nw_protocol_options_t tls_options) {
            sec_protocol_options_t sec_opts = nw_tls_copy_sec_protocol_options(tls_options);
            // Chromecast devices present self-signed certificates on LAN port 8009.
            sec_protocol_options_set_verify_block(
                sec_opts,
                ^(sec_protocol_metadata_t metadata, sec_trust_t trust_ref, sec_protocol_verify_complete_t complete) {
                    (void)metadata;
                    (void)trust_ref;
                    complete(true);
                },
                q
            );
            nw_release(sec_opts);
        },
        NW_PARAMETERS_DEFAULT_CONFIGURATION
    );
    if (!params) {
        nw_release(endpoint);
        return -1;
    }

    nw_connection_t conn = nw_connection_create(endpoint, params);
    nw_release(endpoint);
    nw_release(params);
    if (!conn) return -1;

    dispatch_semaphore_t sem = dispatch_semaphore_create(0);
    __block int32_t ready_state = 0; // 1 = ready, -1 = failed
    __block int32_t signaled = 0;

    nw_connection_set_queue(conn, q);
    nw_connection_set_state_changed_handler(conn, ^(nw_connection_state_t state, nw_error_t error) {
        (void)error;
        if (state == nw_connection_state_ready) {
            if (__sync_bool_compare_and_swap(&signaled, 0, 1)) {
                ready_state = 1;
                dispatch_semaphore_signal(sem);
            }
        } else if (state == nw_connection_state_failed || state == nw_connection_state_cancelled) {
            if (__sync_bool_compare_and_swap(&signaled, 0, 1)) {
                ready_state = -1;
                dispatch_semaphore_signal(sem);
            }
        }
    });
    nw_connection_start(conn);

    dispatch_time_t dl = dispatch_time(DISPATCH_TIME_NOW, (int64_t)timeout_ms * 1000000LL);
    long timed_out = dispatch_semaphore_wait(sem, dl);
    if (timed_out != 0 && !__sync_bool_compare_and_swap(&signaled, 0, 1)) {
        // The handler was first after all and is about to signal: the semaphore has to outlive that.
        dispatch_semaphore_wait(sem, DISPATCH_TIME_FOREVER);
        timed_out = 0;
    }
    nw_connection_set_state_changed_handler(conn, NULL);
    dispatch_release(sem);

    if (timed_out != 0 || ready_state != 1) {
        nw_connection_cancel(conn);
        nw_release(conn);
        return -1;
    }

    CastLine *line = calloc(1, sizeof(CastLine));
    if (!line) {
        nw_connection_cancel(conn);
        nw_release(conn);
        return -1;
    }
    line->conn = conn;
    line->refs = 1;
    pthread_mutex_init(&line->mu, NULL);
    pthread_cond_init(&line->arrived, NULL);

    int32_t handle = -1;
    os_unfair_lock_lock(&g_cast_lock);
    for (int32_t i = 0; i < MAX_CAST_CONNS; i++) {
        if (g_cast_lines[i] == NULL) {
            g_cast_lines[i] = line;
            handle = i + 1;
            break;
        }
    }
    os_unfair_lock_unlock(&g_cast_lock);

    if (handle < 0) {
        nw_connection_cancel(conn);
        cast_line_release(line);
    }
    return handle;
}

static CastLine *cast_line_get(int32_t handle) {
    if (handle <= 0 || handle > MAX_CAST_CONNS) return NULL;
    os_unfair_lock_lock(&g_cast_lock);
    CastLine *line = g_cast_lines[handle - 1];
    if (line) line->refs++;
    os_unfair_lock_unlock(&g_cast_lock);
    return line;
}

int32_t cast_tls_send(int32_t handle, const uint8_t *buf, uint64_t len, int32_t timeout_ms) {
    if (!buf || len == 0) return 0;
    CastLine *line = cast_line_get(handle);
    if (!line) return -1;
    if (timeout_ms <= 0) timeout_ms = 5000;

    dispatch_data_t data = dispatch_data_create(buf, (size_t)len, cast_queue(), DISPATCH_DATA_DESTRUCTOR_DEFAULT);
    dispatch_semaphore_t sem = dispatch_semaphore_create(0);
    __block int32_t ok = -1;

    // The block has a reference of its own: it may run after the time limit.
    dispatch_retain(sem);
    nw_connection_send(line->conn, data, NW_CONNECTION_DEFAULT_MESSAGE_CONTEXT, true, ^(nw_error_t error) {
        ok = (error == NULL) ? 0 : -1;
        dispatch_semaphore_signal(sem);
        dispatch_release(sem);
    });
    dispatch_release(data);

    dispatch_time_t dl = dispatch_time(DISPATCH_TIME_NOW, (int64_t)timeout_ms * 1000000LL);
    long timed_out = dispatch_semaphore_wait(sem, dl);
    int32_t sent = (timed_out == 0 && ok == 0) ? 0 : -1;
    dispatch_release(sem);
    cast_line_release(line);
    return sent;
}

// Append to what has arrived. Call with `line->mu` held.
static bool cast_line_keep(CastLine *line, const void *bytes, size_t size) {
    if (line->cap - line->len < size) {
        size_t cap = line->cap ? line->cap : 4096;
        while (cap - line->len < size) cap *= 2;
        uint8_t *more = realloc(line->bytes, cap);
        if (!more) return false;
        line->bytes = more;
        line->cap = cap;
    }
    memcpy(line->bytes + line->len, bytes, size);
    line->len += size;
    return true;
}

// Wait until `want` bytes have arrived. Call with `line->mu` held. What came too late stays for the next caller.
static bool cast_line_wait(CastLine *line, size_t want, uint64_t deadline_ns) {
    while (line->len < want) {
        if (line->ended) return false;
        if (!line->receiving) {
            line->receiving = true;
            cast_line_retain(line);
            nw_connection_receive(line->conn, 1, 65536, ^(dispatch_data_t content, nw_content_context_t context, bool is_complete, nw_error_t error) {
                (void)context;
                pthread_mutex_lock(&line->mu);
                __block bool kept = true;
                if (content != NULL) {
                    dispatch_data_apply(content, ^bool(dispatch_data_t region, size_t offset, const void *buffer, size_t size) {
                        (void)region;
                        (void)offset;
                        kept = cast_line_keep(line, buffer, size);
                        return kept;
                    });
                }
                if (error != NULL || is_complete || !kept) line->ended = true;
                line->receiving = false;
                pthread_cond_broadcast(&line->arrived);
                pthread_mutex_unlock(&line->mu);
                cast_line_release(line);
            });
        }
        uint64_t now = clock_gettime_nsec_np(CLOCK_UPTIME_RAW);
        if (now >= deadline_ns) return false;
        struct timespec left = {
            .tv_sec = (time_t)((deadline_ns - now) / 1000000000ULL),
            .tv_nsec = (long)((deadline_ns - now) % 1000000000ULL),
        };
        pthread_cond_timedwait_relative_np(&line->arrived, &line->mu, &left);
    }
    return true;
}

// Take the next message: a big-endian u32 length, then that many bytes, which are all that goes into `buf`.
// Returns its length, or 0 when it is not all there in time (it stays, however much of it came), or -1 when the
// connection has ended or the message cannot be one.
int32_t cast_tls_recv_message(int32_t handle, uint8_t *buf, uint64_t cap, int32_t timeout_ms) {
    if (!buf || cap == 0 || cap > 16777216ULL) return -1;
    CastLine *line = cast_line_get(handle);
    if (!line) return -1;
    if (timeout_ms <= 0) timeout_ms = 5000;
    uint64_t deadline_ns = clock_gettime_nsec_np(CLOCK_UPTIME_RAW) + (uint64_t)timeout_ms * 1000000ULL;

    pthread_mutex_lock(&line->mu);
    int32_t result = -1;
    if (cast_line_wait(line, 4, deadline_ns)) {
        size_t size = ((size_t)line->bytes[0] << 24) | ((size_t)line->bytes[1] << 16) | ((size_t)line->bytes[2] << 8) | (size_t)line->bytes[3];
        if (size == 0 || size > cap) {
            // Nobody can tell where the message after this one begins.
            line->ended = true;
            line->len = 0;
        } else if (cast_line_wait(line, 4 + size, deadline_ns)) {
            memcpy(buf, line->bytes + 4, size);
            line->len -= 4 + size;
            memmove(line->bytes, line->bytes + 4 + size, line->len);
            result = (int32_t)size;
        }
    }
    if (result < 0 && !line->ended) result = 0;
    pthread_mutex_unlock(&line->mu);
    cast_line_release(line);
    return result;
}

void cast_tls_close(int32_t handle) {
    if (handle <= 0 || handle > MAX_CAST_CONNS) return;
    os_unfair_lock_lock(&g_cast_lock);
    CastLine *line = g_cast_lines[handle - 1];
    g_cast_lines[handle - 1] = NULL;
    os_unfair_lock_unlock(&g_cast_lock);
    if (line) {
        // A receive that is under way ends with an error, and lets go of the line.
        nw_connection_cancel(line->conn);
        cast_line_release(line);
    }
}

// Probe the Mac's exact local LAN IPv4 interface that routes to peer_ip (sends ZERO packets!).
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

// --- Native macOS mDNSResponder (_googlecast._tcp) passive Cast device discovery ---

#define MAX_CAST_DEVS 16

typedef struct {
    char instance[160];
    char domain[96];
    char host[192];
    char id[96];
    char name[128];
    char model[128];
    char status[192];
    char ip[64];
    uint16_t port;
    uint32_t if_idx;
    int busy;
    int resolved;
    int got_ip;
} CastDiscDev;

typedef struct {
    CastDiscDev devs[MAX_CAST_DEVS];
    int count;
} CastDiscCtx;

static void copy_txt_key(const unsigned char *txt, uint16_t txt_len, const char *key, char *dst, size_t dst_cap) {
    dst[0] = '\0';
    uint8_t vlen = 0;
    const void *val = TXTRecordGetValuePtr(txt_len, txt, key, &vlen);
    if (!val || vlen == 0) return;
    size_t n = vlen;
    if (n >= dst_cap) n = dst_cap - 1;
    memcpy(dst, val, n);
    dst[n] = '\0';
}

static void DNSSD_API on_cast_browse(
    DNSServiceRef sdRef,
    DNSServiceFlags flags,
    uint32_t interfaceIndex,
    DNSServiceErrorType err,
    const char *serviceName,
    const char *regtype,
    const char *replyDomain,
    void *context
) {
    (void)sdRef; (void)regtype;
    if (err != kDNSServiceErr_NoError || !(flags & kDNSServiceFlagsAdd) || !serviceName) return;
    CastDiscCtx *ctx = (CastDiscCtx *)context;
    for (int i = 0; i < ctx->count; i++) {
        if (strcmp(ctx->devs[i].instance, serviceName) == 0) return;
    }
    if (ctx->count >= MAX_CAST_DEVS) return;
    CastDiscDev *d = &ctx->devs[ctx->count++];
    memset(d, 0, sizeof(*d));
    snprintf(d->instance, sizeof(d->instance), "%s", serviceName);
    snprintf(d->domain, sizeof(d->domain), "%s", replyDomain ? replyDomain : "local.");
    d->if_idx = interfaceIndex;
}

static void DNSSD_API on_cast_resolve(
    DNSServiceRef sdRef,
    DNSServiceFlags flags,
    uint32_t interfaceIndex,
    DNSServiceErrorType err,
    const char *fullname,
    const char *hosttarget,
    uint16_t port_be,
    uint16_t txtLen,
    const unsigned char *txtRecord,
    void *context
) {
    (void)sdRef; (void)flags; (void)interfaceIndex; (void)fullname;
    if (err != kDNSServiceErr_NoError) return;
    CastDiscDev *d = (CastDiscDev *)context;
    if (hosttarget) snprintf(d->host, sizeof(d->host), "%s", hosttarget);
    d->port = ntohs(port_be);
    copy_txt_key(txtRecord, txtLen, "id", d->id, sizeof(d->id));
    copy_txt_key(txtRecord, txtLen, "fn", d->name, sizeof(d->name));
    copy_txt_key(txtRecord, txtLen, "md", d->model, sizeof(d->model));
    copy_txt_key(txtRecord, txtLen, "rs", d->status, sizeof(d->status));
    char st_buf[16];
    copy_txt_key(txtRecord, txtLen, "st", st_buf, sizeof(st_buf));
    d->busy = (st_buf[0] == '1') ? 1 : 0;
    if (!d->name[0]) snprintf(d->name, sizeof(d->name), "%s", d->instance);
    if (!d->id[0]) snprintf(d->id, sizeof(d->id), "%s", d->instance);
    d->resolved = 1;
}

static void DNSSD_API on_cast_addr(
    DNSServiceRef sdRef,
    DNSServiceFlags flags,
    uint32_t interfaceIndex,
    DNSServiceErrorType err,
    const char *hostname,
    const struct sockaddr *address,
    uint32_t ttl,
    void *context
) {
    (void)sdRef; (void)flags; (void)interfaceIndex; (void)hostname; (void)ttl;
    if (err != kDNSServiceErr_NoError || !address) return;
    if (address->sa_family != AF_INET) return;
    CastDiscDev *d = (CastDiscDev *)context;
    const struct sockaddr_in *sin = (const struct sockaddr_in *)address;
    if (inet_ntop(AF_INET, &sin->sin_addr, d->ip, sizeof(d->ip))) {
        d->got_ip = 1;
    }
}

static void pump_dnssd(DNSServiceRef ref, int max_ms, int *stop_flag) {
    int fd = DNSServiceRefSockFD(ref);
    if (fd < 0) return;
    int elapsed = 0;
    while (elapsed < max_ms) {
        if (stop_flag && *stop_flag) break;
        struct pollfd pfd = { .fd = fd, .events = POLLIN, .revents = 0 };
        int wait = max_ms - elapsed;
        if (wait > 50) wait = 50;
        int rc = poll(&pfd, 1, wait);
        if (rc > 0 && (pfd.revents & POLLIN)) {
            if (DNSServiceProcessResult(ref) != kDNSServiceErr_NoError) break;
        }
        elapsed += wait;
    }
}

static size_t append_json_escaped(char *out, size_t cap, size_t pos, const char *s) {
    if (pos < cap) out[pos++] = '"';
    for (size_t i = 0; s && s[i] && pos + 6 < cap; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c == '"' || c == '\\') {
            out[pos++] = '\\';
            out[pos++] = (char)c;
        } else if (c >= 0x20 && c != 0x7f) {
            out[pos++] = (char)c;
        }
    }
    if (pos < cap) out[pos++] = '"';
    return pos;
}

static size_t append_raw(char *out, size_t cap, size_t pos, const char *s) {
    for (size_t i = 0; s && s[i] && pos < cap; i++) {
        out[pos++] = s[i];
    }
    return pos;
}

// Discover Cast devices passively via macOS mDNSResponder, writing JSON array into `out_buf`.
int32_t cast_discover_json(uint8_t *out_buf, uint64_t out_cap, int32_t timeout_ms) {
    if (!out_buf || out_cap < 32) return -1;
    if (timeout_ms <= 0) timeout_ms = 500;
    CastDiscCtx ctx;
    memset(&ctx, 0, sizeof(ctx));

    DNSServiceRef browse_ref = NULL;
    if (DNSServiceBrowse(&browse_ref, 0, 0, "_googlecast._tcp", "local.", on_cast_browse, &ctx) == kDNSServiceErr_NoError) {
        int browse_ms = timeout_ms / 2;
        if (browse_ms < 200) browse_ms = 200;
        pump_dnssd(browse_ref, browse_ms, NULL);
        DNSServiceRefDeallocate(browse_ref);
    }

    for (int i = 0; i < ctx.count; i++) {
        CastDiscDev *d = &ctx.devs[i];
        DNSServiceRef res_ref = NULL;
        if (DNSServiceResolve(&res_ref, 0, d->if_idx, d->instance, "_googlecast._tcp", d->domain, on_cast_resolve, d) == kDNSServiceErr_NoError) {
            pump_dnssd(res_ref, 300, &d->resolved);
            DNSServiceRefDeallocate(res_ref);
        }
        if (d->resolved && d->host[0]) {
            DNSServiceRef addr_ref = NULL;
            if (DNSServiceGetAddrInfo(&addr_ref, 0, d->if_idx, kDNSServiceProtocol_IPv4, d->host, on_cast_addr, d) == kDNSServiceErr_NoError) {
                pump_dnssd(addr_ref, 300, &d->got_ip);
                DNSServiceRefDeallocate(addr_ref);
            }
        }
    }

    char *out = (char *)out_buf;
    size_t cap = (size_t)out_cap;
    size_t pos = 0;
    pos = append_raw(out, cap, pos, "{\"devices\":[");
    int emitted = 0;
    for (int i = 0; i < ctx.count; i++) {
        CastDiscDev *d = &ctx.devs[i];
        if (!d->resolved || !d->got_ip || d->port == 0) continue;
        if (emitted > 0) pos = append_raw(out, cap, pos, ",");
        emitted++;
        pos = append_raw(out, cap, pos, "{\"id\":");
        pos = append_json_escaped(out, cap, pos, d->id);
        pos = append_raw(out, cap, pos, ",\"name\":");
        pos = append_json_escaped(out, cap, pos, d->name);
        pos = append_raw(out, cap, pos, ",\"model\":");
        pos = append_json_escaped(out, cap, pos, d->model);
        pos = append_raw(out, cap, pos, ",\"ip\":");
        pos = append_json_escaped(out, cap, pos, d->ip);
        char pbuf[32];
        snprintf(pbuf, sizeof(pbuf), ",\"port\":%u,\"status\":", (unsigned)d->port);
        pos = append_raw(out, cap, pos, pbuf);
        pos = append_json_escaped(out, cap, pos, d->status);
        pos = append_raw(out, cap, pos, d->busy ? ",\"busy\":true}" : ",\"busy\":false}");
    }
    pos = append_raw(out, cap, pos, "]}");
    return (int32_t)pos;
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
