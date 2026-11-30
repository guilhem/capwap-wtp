#include "session.h"

#include <string.h>

enum { RETRANSMIT_MS = 3000, MAX_RETRANSMITS = 5, DATA_KEEPALIVE_MS = 30000,
       DATA_DEAD_MS = 60000, DEFAULT_ECHO_MS = 30000, POLL_MS = 100,
       MAX_NAME = 64, AC_CLEAR_DATA = 2, AC_DTLS_DATA = 4,
       CONFIG_FAILURE = 13, UNSUPPORTED_REQUEST = 19, MISSING_ELEMENT = 20 };

struct session {
    const struct cw_io *io;
    const struct cw_identity *identity;
    struct cw_packet request;
    struct cw_packet response;
    struct cw_reassembly assembly;
    uint8_t receive[CW_MAX];
    uint8_t id[CW_SESSION];
    uint8_t sequence;
    uint8_t data_policy;
    unsigned echo_ms;
    char ac_name[513];
    uint8_t last_sequence;
    uint8_t last_response[40];
    size_t last_length;
};

static bool text_element(const char *name)
{
    return name != NULL && strlen(name) > 0 && strlen(name) <= MAX_NAME;
}

static void report(struct session *s, const char *state)
{
    if (s->io->state != NULL)
        s->io->state(s->io->context, state);
}

static bool stopped(struct session *s)
{
    return s->io->stopped != NULL && s->io->stopped(s->io->context);
}

static uint64_t now(struct session *s)
{
    return s->io->now_ms(s->io->context);
}

static void request(struct session *s, uint32_t type)
{
    cw_begin(&s->request, type, s->sequence++);
}

static bool byte_element(struct cw_packet *packet, uint16_t type, uint8_t byte)
{
    return cw_append(packet, type, &byte, 1);
}

static bool result_element(struct cw_packet *packet, uint32_t result)
{
    uint8_t value[4];
    cw_put32(value, result);
    return cw_append(packet, CW_RESULT, value, sizeof(value));
}

static bool send_request(struct session *s, enum cw_channel channel)
{
    return s->io->send(s->io->context, channel, s->request.bytes,
                       s->request.length) == 0;
}

static size_t sub_element(uint8_t *dest, uint16_t type, const char *value)
{
    size_t size = strlen(value);
    cw_put16(dest, type);
    cw_put16(dest + 2, (uint16_t)size);
    memcpy(dest + 4, value, size);
    return size + 4;
}

static bool radio_info(struct session *s)
{
    uint8_t radio[] = { 1, 0, 0, 0, s->identity->radio_types };
    return s->identity->radio_types == 0 ||
           cw_append(&s->request, CW_RADIO_INFO, radio, sizeof(radio));
}

static bool identity_elements(struct session *s)
{
    uint8_t board[4 + 2 * (4 + MAX_NAME)];
    cw_put32(board, s->identity->enterprise);
    size_t size = 4 + sub_element(board + 4, 0, s->identity->model);
    size += sub_element(board + size, 1, s->identity->serial);

    uint8_t radios = s->identity->radio_types != 0;
    uint8_t descriptor[33] = { 1, radios, 1, 1, 0, radios ? 8 : 0 };
    for (unsigned type = 0; type < 3; ++type) {
        size_t pos = 6 + type * 9;
        cw_put16(descriptor + pos + 4, (uint16_t)type);
        cw_put16(descriptor + pos + 6, 1);
        descriptor[pos + 8] = '1';
    }
    return cw_append(&s->request, CW_BOARD_DATA, board, size) &&
           cw_append(&s->request, CW_DESCRIPTOR, descriptor, sizeof(descriptor)) &&
           byte_element(&s->request, CW_TUNNEL_MODE, 2) &&
           byte_element(&s->request, CW_MAC_TYPE, 0) && radio_info(s);
}

static int read_control(struct session *s, enum cw_channel channel,
                        unsigned timeout_ms, struct cw_message *message)
{
    int got = s->io->receive(s->io->context, channel, s->receive,
                             sizeof(s->receive), timeout_ms);
    if (got <= 0)
        return got;
    if (channel == CW_PROBE)
        return cw_parse(s->receive, (size_t)got, message) ? 1 : 0;
    return cw_ingest(&s->assembly, s->receive, (size_t)got, now(s), message)
           ? 1 : 0;
}

static bool read_ac(struct session *s, const struct cw_message *message)
{
    struct cw_element_view name, descriptor, address;
    if (!cw_find(message, CW_AC_NAME, &name) || name.length == 0 ||
        name.length > sizeof(s->ac_name) - 1 ||
        memchr(name.value, 0, name.length) != NULL ||
        !cw_find(message, CW_AC_DESCRIPTOR, &descriptor) || descriptor.length < 12 ||
        !cw_find(message, CW_AC_IPV4, &address) || address.length != 6)
        return false;

    memcpy(s->ac_name, name.value, name.length);
    s->ac_name[name.length] = '\0';
    s->data_policy = descriptor.value[11];
    return true;
}

static bool has_size(const struct cw_message *message, uint16_t type, size_t size)
{
    struct cw_element_view element;
    return cw_find(message, type, &element) && element.length == size;
}

static bool address_list(const struct cw_message *message, uint16_t type,
                         size_t width)
{
    struct cw_element_view element;
    return cw_find(message, type, &element) && element.length >= width &&
           element.length % width == 0;
}

static bool configuration_response(const struct cw_message *message)
{
    return has_size(message, CW_TIMERS, 2) &&
           has_size(message, CW_DECRYPTION_PERIOD, 3) &&
           has_size(message, CW_IDLE_TIMEOUT, 4) && has_size(message, CW_FALLBACK, 1) &&
           (address_list(message, CW_AC_IPV4_LIST, 4) ||
            address_list(message, CW_AC_IPV6_LIST, 16));
}

static bool transact(struct session *s, enum cw_channel channel, uint32_t type,
                     struct cw_message *response)
{
    for (unsigned attempt = 0; attempt <= MAX_RETRANSMITS && !stopped(s); ++attempt) {
        if (!send_request(s, channel))
            return false;
        unsigned wait = RETRANSMIT_MS << attempt;
        unsigned limit = s->echo_ms / 2;
        uint64_t deadline = now(s) + (wait < limit ? wait : limit);
        while (!stopped(s) && now(s) < deadline) {
            int got = read_control(s, channel, POLL_MS, response);
            if (got < 0)
                return false;
            if (got != 0 && response->type == type + 1 &&
                response->sequence == s->request.bytes[12] &&
                (channel != CW_PROBE || read_ac(s, response)) &&
                (type != CW_CONFIG_STATUS || configuration_response(response)))
                return true;
        }
    }
    return false;
}

static bool success(const struct cw_message *message, bool required)
{
    struct cw_element_view result;
    if (!cw_find(message, CW_RESULT, &result))
        return !required;
    return result.length == 4 &&
           (cw_get32(result.value) == 0 || cw_get32(result.value) == 2);
}

static bool establish(struct session *s)
{
    struct cw_message reply;
    const struct cw_io *io = s->io;
    void *context = io->context;

    report(s, "discovery");
    if (io->open(context, CW_PROBE, false) != 0)
        return false;
    request(s, CW_DISCOVERY);
    if (!byte_element(&s->request, CW_DISCOVERY_TYPE, s->identity->discovery_type) ||
        !identity_elements(s) || !transact(s, CW_PROBE, CW_DISCOVERY, &reply))
        return false;

    report(s, "dtls");
    if (io->open(context, CW_CONTROL, true) != 0)
        return false;
    uint8_t address[4];
    if (io->local_ipv4(context, address) != 0)
        return false;

    report(s, "join");
    request(s, CW_JOIN);
    uint8_t maximum_message[2];
    cw_put16(maximum_message, CW_MAX);
    if (!identity_elements(s) || !cw_append(&s->request, CW_LOCATION, "LAN", 3) ||
        !cw_append(&s->request, CW_NAME, s->identity->name, strlen(s->identity->name)) ||
        !cw_append(&s->request, CW_SESSION_ID, s->id, sizeof(s->id)) ||
        !cw_append(&s->request, CW_LOCAL_IPV4, address, sizeof(address)) ||
        !byte_element(&s->request, CW_ECN, 0) ||
        !cw_append(&s->request, CW_MAX_MESSAGE, maximum_message, sizeof(maximum_message)) ||
        !transact(s, CW_CONTROL, CW_JOIN, &reply) || !success(&reply, true) ||
        !read_ac(s, &reply))
        return false;

    report(s, "configure");
    request(s, CW_CONFIG_STATUS);
    const uint8_t device_admin[] = { 0xff, 1 };
    uint8_t radio_admin[] = { 1, s->identity->radio_types ? 1 : 2 };
    const uint8_t statistics_timer[] = { 0, 120 };
    uint8_t reboot[15];
    memset(reboot, 0xff, sizeof(reboot));
    if (!cw_append(&s->request, CW_AC_NAME, s->ac_name, strlen(s->ac_name)) ||
        !cw_append(&s->request, CW_ADMIN_RADIO, device_admin, sizeof(device_admin)) ||
        !cw_append(&s->request, CW_ADMIN_RADIO, radio_admin, sizeof(radio_admin)) ||
        !cw_append(&s->request, CW_STATISTICS_TIMER, statistics_timer, sizeof(statistics_timer)) ||
        !cw_append(&s->request, CW_REBOOT_STATS, reboot, sizeof(reboot)) ||
        !radio_info(s) || !transact(s, CW_CONTROL, CW_CONFIG_STATUS, &reply) ||
        !success(&reply, false))
        return false;

    struct cw_element_view timers;
    if (cw_find(&reply, CW_TIMERS, &timers) && timers.length == 2 && timers.value[1] != 0)
        s->echo_ms = (unsigned)timers.value[1] * 1000;

    request(s, CW_CHANGE_STATE);
    const uint8_t radio_oper[] = {
        1, s->identity->radio_types ? 1 : 2, s->identity->radio_types ? 0 : 3
    };
    if (!cw_append(&s->request, CW_OPER_RADIO, radio_oper, sizeof(radio_oper)) ||
        !result_element(&s->request, 0) ||
        !transact(s, CW_CONTROL, CW_CHANGE_STATE, &reply) || !success(&reply, false))
        return false;

    report(s, "data-check");
    bool data_dtls = (s->data_policy & AC_DTLS_DATA) != 0;
    return (data_dtls || (s->data_policy & AC_CLEAR_DATA) != 0) &&
           io->open(context, CW_DATA, data_dtls) == 0;
}

static uint32_t apply(struct session *s, const struct cw_message *message,
                      uint8_t assigned[8], bool *include_bssid)
{
    struct cw_element_view wlan;
    switch (message->type) {
    case CW_CONFIG_UPDATE:
    case CW_STATION_CONFIG:
        break;
    case CW_WLAN_CONFIG:
        if (cw_find(message, CW_ADD_WLAN, &wlan)) {
            if (wlan.length < 20)
                return CONFIG_FAILURE;
            size_t key = cw_get16(wlan.value + 6);
            if (key > wlan.length - 20 || wlan.length - 19 - key > 32 ||
                wlan.value[0] != 1 || wlan.value[1] != 1 ||
                wlan.value[16 + key] != 0 || wlan.value[17 + key] != 0)
                return CONFIG_FAILURE;
            *include_bssid = true;
            assigned[0] = wlan.value[0];
            assigned[1] = wlan.value[1];
        } else if (message->length == 0) {
            return MISSING_ELEMENT;
        }
        break;
    default:
        return UNSUPPORTED_REQUEST;
    }

    if (s->io->radio_config == NULL)
        return CONFIG_FAILURE;
    return s->io->radio_config(s->io->context, message, assigned + 2);
}

static bool respond(struct session *s, const struct cw_message *message)
{
    if (s->last_length != 0) {
        uint8_t distance = (uint8_t)(message->sequence - s->last_sequence);
        if (distance == 0)
            return s->io->send(s->io->context, CW_CONTROL, s->last_response,
                               s->last_length) == 0;
        if (distance >= 128)
            return true;
    }

    uint8_t assigned[8] = { 0 };
    bool include_bssid = false;
    uint32_t result = apply(s, message, assigned, &include_bssid);
    cw_begin(&s->response, message->type + 1, message->sequence);
    if (!result_element(&s->response, result) ||
        (result == 0 && include_bssid &&
         !cw_append(&s->response, CW_ASSIGNED_BSSID, assigned, sizeof(assigned))))
        return false;

    s->last_sequence = message->sequence;
    s->last_length = s->response.length;
    memcpy(s->last_response, s->response.bytes, s->last_length);
    return s->io->send(s->io->context, CW_CONTROL, s->last_response,
                       s->last_length) == 0;
}

static bool keepalive(struct session *s, const uint8_t payload[CW_KEEPALIVE])
{
    return s->io->send(s->io->context, CW_DATA, payload, CW_KEEPALIVE) == 0;
}

static bool run(struct session *s)
{
    uint8_t payload[CW_KEEPALIVE];
    cw_make_keepalive(payload, s->id);
    uint64_t data_send = now(s), data_deadline = data_send + DATA_DEAD_MS;
    uint64_t echo_send = data_send + s->echo_ms;
    unsigned echo_count = 0;
    bool running = false, waiting_data = true;

    while (!stopped(s)) {
        uint64_t current = now(s);
        if (current >= data_deadline)
            return false;
        if (current >= data_send) {
            if (!keepalive(s, payload))
                return false;
            if (!waiting_data)
                data_deadline = current + DATA_DEAD_MS;
            waiting_data = true;
            data_send = current + RETRANSMIT_MS;
        }
        if (running && current >= echo_send) {
            if (echo_count > MAX_RETRANSMITS)
                return false;
            if (echo_count == 0)
                request(s, CW_ECHO);
            if (!send_request(s, CW_CONTROL))
                return false;
            unsigned wait = RETRANSMIT_MS << echo_count++;
            unsigned limit = s->echo_ms / 2;
            echo_send = current + (wait < limit ? wait : limit);
        }

        struct cw_message message;
        int control = read_control(s, CW_CONTROL, POLL_MS, &message);
        if (control < 0)
            return false;
        if (control != 0) {
            if (running && (message.type & 1u) != 0 && !respond(s, &message))
                return false;
            if (echo_count != 0 && message.type == CW_ECHO + 1 &&
                message.sequence == s->request.bytes[12]) {
                echo_count = 0;
                echo_send = now(s) + s->echo_ms;
            }
        }

        int data = s->io->receive(s->io->context, CW_DATA, s->receive,
                                  sizeof(s->receive), 0);
        if (data < 0)
            return false;
        if (data != 0 && waiting_data &&
            cw_check_keepalive(s->receive, (size_t)data, s->id)) {
            waiting_data = false;
            data_send = now(s) + DATA_KEEPALIVE_MS;
            data_deadline = data_send + DATA_DEAD_MS;
            if (!running) {
                running = true;
                echo_send = now(s) + s->echo_ms;
                report(s, "run");
            }
        }
    }
    return true;
}

int cw_run(const struct cw_io *io, const struct cw_identity *identity)
{
    if (identity->enterprise == 0 || !text_element(identity->name) ||
        !text_element(identity->model) || !text_element(identity->serial))
        return -1;

    struct session s = { .io = io, .identity = identity, .echo_ms = DEFAULT_ECHO_MS };
    bool ok = io->random(io->context, s.id, sizeof(s.id)) == 0 &&
              io->random(io->context, &s.sequence, 1) == 0 &&
              establish(&s) && run(&s);
    if (io->radio_stop != NULL)
        io->radio_stop(io->context);
    io->close(io->context);
    return ok || stopped(&s) ? 0 : -1;
}
