#ifndef CAPWAP_H
#define CAPWAP_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

enum { CW_MAX = 4096, CW_HEADER = 8, CW_SESSION = 16, CW_KEEPALIVE = 30 };

enum cw_type {
    CW_DISCOVERY = 1, CW_JOIN = 3, CW_CONFIG_STATUS = 5,
    CW_CONFIG_UPDATE = 7, CW_EVENT = 9, CW_CHANGE_STATE = 11, CW_ECHO = 13,
    CW_STATION_CONFIG = 25, CW_WLAN_CONFIG = 3398913
};

enum cw_element {
    CW_AC_DESCRIPTOR = 1, CW_AC_IPV4_LIST = 2, CW_AC_IPV6_LIST = 3,
    CW_AC_NAME = 4, CW_ADD_STATION = 8,
    CW_AC_IPV4 = 10, CW_LOCAL_IPV4 = 30, CW_TIMERS = 12, CW_DISCOVERY_TYPE = 20,
    CW_DECRYPTION_PERIOD = 16, CW_IDLE_TIMEOUT = 23, CW_FALLBACK = 40,
    CW_ECN = 53, CW_LOCATION = 28, CW_MAX_MESSAGE = 29, CW_ADMIN_RADIO = 31,
    CW_OPER_RADIO = 32,
    CW_RESULT = 33, CW_SESSION_ID = 35, CW_STATISTICS_TIMER = 36,
    CW_BOARD_DATA = 38, CW_DESCRIPTOR = 39, CW_TUNNEL_MODE = 41,
    CW_MAC_TYPE = 44, CW_NAME = 45, CW_REBOOT_STATS = 48, CW_DELETE_STATION = 18,
    CW_ADD_WLAN = 1024, CW_ASSIGNED_BSSID = 1026, CW_DELETE_WLAN = 1027,
    CW_IEEE_IE = 1029, CW_STATION_KEY = 1038, CW_RADIO_INFO = 1048
};

struct cw_packet {
    uint8_t bytes[CW_MAX];
    size_t length;
};

struct cw_message {
    uint32_t type;
    uint8_t sequence;
    const uint8_t *elements;
    size_t length;
};

struct cw_element_view {
    uint16_t type;
    const uint8_t *value;
    size_t length;
};

struct cw_reassembly {
    uint8_t bytes[CW_MAX];
    uint8_t received[(CW_MAX - CW_HEADER) / 64 + 1];
    size_t total;
    size_t high;
    uint64_t expires;
    uint16_t id;
    bool active;
};

uint16_t cw_get16(const uint8_t *bytes);
uint32_t cw_get32(const uint8_t *bytes);
void cw_put16(uint8_t *bytes, uint16_t value);
void cw_put32(uint8_t *bytes, uint32_t value);

void cw_begin(struct cw_packet *packet, uint32_t type, uint8_t sequence);
bool cw_append(struct cw_packet *packet, uint16_t type, const void *value,
               size_t size);
bool cw_parse(const uint8_t *bytes, size_t size, struct cw_message *message);
bool cw_next(const uint8_t **cursor, size_t *remaining,
             struct cw_element_view *element);
bool cw_find(const struct cw_message *message, uint16_t type,
             struct cw_element_view *element);
bool cw_ingest(struct cw_reassembly *assembly, const uint8_t *bytes, size_t size,
               uint64_t now, struct cw_message *message);
void cw_make_keepalive(uint8_t packet[CW_KEEPALIVE],
                       const uint8_t session[CW_SESSION]);
bool cw_check_keepalive(const uint8_t *packet, size_t size,
                        const uint8_t session[CW_SESSION]);

#endif
