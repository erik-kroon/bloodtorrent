// Television on Linux, which the engine cannot do yet: it finds none, and reaches none. `cast_tls.c` is the one that can, with
// what only macOS has.

#include <stdint.h>
#include <string.h>

int32_t cast_tls_connect(const uint8_t *host, uint64_t host_len, uint16_t port, int32_t timeout_ms) {
    (void)host; (void)host_len; (void)port; (void)timeout_ms;
    return -1;
}

int32_t cast_tls_send(int32_t handle, const uint8_t *buf, uint64_t len, int32_t timeout_ms) {
    (void)handle; (void)buf; (void)len; (void)timeout_ms;
    return -1;
}

int32_t cast_tls_recv_message(int32_t handle, uint8_t *buf, uint64_t cap, int32_t timeout_ms) {
    (void)handle; (void)buf; (void)cap; (void)timeout_ms;
    return -1;
}

void cast_tls_close(int32_t handle) { (void)handle; }

int32_t cast_discover_json(uint8_t *out_buf, uint64_t out_cap, int32_t timeout_ms) {
    static const char none[] = "{\"devices\":[]}";
    (void)timeout_ms;
    if (!out_buf || out_cap < sizeof(none)) return -1;
    memcpy(out_buf, none, sizeof(none) - 1);
    return (int32_t)(sizeof(none) - 1);
}
