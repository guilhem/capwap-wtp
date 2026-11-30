#ifndef CAPWAP_SESSION_H
#define CAPWAP_SESSION_H

#include "capwap.h"

enum cw_channel { CW_PROBE, CW_CONTROL, CW_DATA };

struct cw_identity {
    const char *name;
    const char *model;
    const char *serial;
    uint32_t enterprise;
    uint8_t radio_types; /* RFC 5416 §6.25, zero for no available radio */
    uint8_t discovery_type; /* 1 for static, 2 for DHCP, 0 for broadcast */
};

struct cw_io {
    void *context;
    /* Return 0 on success, -1 on an I/O error. Open PROBE first. The adapter
     * uses the source of the accepted probe response for CONTROL and DATA. */
    int (*open)(void *context, enum cw_channel channel, bool dtls);
    /* Return 0 when the full datagram was sent. */
    int (*send)(void *context, enum cw_channel channel, const uint8_t *bytes,
                size_t size);
    /* Return the bytes received, 0 on timeout, -1 on an I/O error. */
    int (*receive)(void *context, enum cw_channel channel, uint8_t *bytes,
                   size_t capacity, unsigned timeout_ms);
    int (*random)(void *context, uint8_t *bytes, size_t size);
    int (*local_ipv4)(void *context, uint8_t address[4]);
    uint64_t (*now_ms)(void *context);
    bool (*stopped)(void *context);
    /* Close all I/O and discard the bound peer. */
    void (*close)(void *context);
    void (*state)(void *context, const char *state);
    /* The driver must validate and apply a complete request atomically.
     * Return the CAPWAP result code and fill the BSSID on Add WLAN success. */
    uint32_t (*radio_config)(void *context, const struct cw_message *request,
                             uint8_t bssid[6]);
    void (*radio_stop)(void *context);
};

/* Run one management session, returning 0 on operator stop, -1 on failure.
 * A caller can start a new session after the RFC 5415 silent interval. */
int cw_run(const struct cw_io *io, const struct cw_identity *identity);

#endif
