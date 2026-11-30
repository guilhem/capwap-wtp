#include "session.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

static size_t fragment(uint8_t *bytes, const struct cw_packet *source,
                       size_t offset, size_t length, bool last)
{
    memcpy(bytes, source->bytes, 8);
    bytes[3] = last ? 0xc0 : 0x80;
    cw_put16(bytes + 4, 0x1234);
    cw_put16(bytes + 6, (uint16_t)offset);
    memcpy(bytes + 8, source->bytes + 8 + offset, length);
    return length + 8;
}

static void wire_format(void)
{
    struct cw_packet packet;
    struct cw_message message;
    struct cw_element_view element;
    static const uint8_t echo[] = {
        0, 0x10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 13, 0xff, 0, 3, 0
    };
    cw_begin(&packet, CW_ECHO, 255);
    assert(packet.length == sizeof(echo));
    assert(memcmp(packet.bytes, echo, sizeof(echo)) == 0);
    assert(cw_parse(echo, sizeof(echo), &message));
    assert(message.type == CW_ECHO && message.sequence == 255 && message.length == 0);
    assert(!cw_parse(echo, sizeof(echo) - 1, &message));

    const uint8_t value[CW_MAX - 20] = { 0x83, 0x76 };
    assert(cw_append(&packet, 37, value, sizeof(value)));
    assert(packet.length == CW_MAX);
    assert(!cw_append(&packet, 37, NULL, 0));
    assert(cw_parse(packet.bytes, packet.length, &message));

    struct cw_reassembly assembly = { 0 };
    uint8_t bytes[CW_MAX];
    const size_t end = CW_MAX - CW_HEADER;
    size_t size = fragment(bytes, &packet, 3072, end - 3072, true);
    assert(!cw_ingest(&assembly, bytes, size, 100, &message));
    size = fragment(bytes, &packet, 0, 1024, false);
    assert(!cw_ingest(&assembly, bytes, size, 100, &message));
    assert(!cw_ingest(&assembly, bytes, size, 100, &message));
    size = fragment(bytes, &packet, 1016, 16, false);
    assert(!cw_ingest(&assembly, bytes, size, 100, &message));
    size = fragment(bytes, &packet, 1024, 2048, false);
    assert(cw_ingest(&assembly, bytes, size, 100, &message));
    assert(cw_find(&message, 37, &element));
    assert(element.length == sizeof(value));
    assert(memcmp(value, element.value, sizeof(value)) == 0);

    packet.bytes[19]++;
    assert(!cw_parse(packet.bytes, packet.length, &message));

    uint8_t id[CW_SESSION] = { 0x12, 0x34 };
    uint8_t keepalive[CW_KEEPALIVE];
    cw_make_keepalive(keepalive, id);
    assert(keepalive[3] == 8 && cw_get16(keepalive + 8) == 22);
    assert(cw_check_keepalive(keepalive, sizeof(keepalive), id));
    keepalive[14]++;
    assert(!cw_check_keepalive(keepalive, sizeof(keepalive), id));
}

struct stub {
    uint64_t time;
    uint8_t id[CW_SESSION];
    struct cw_packet reply[2];
    uint8_t data[CW_KEEPALIVE];
    unsigned discovery_count;
    unsigned configuration_requests;
    unsigned echo_count;
    unsigned config_responses;
    unsigned radio_calls;
    unsigned duplicates;
    uint8_t data_policy;
    bool data_buffered;
    bool reject_dtls;
    bool opened_data;
    bool data_uses_dtls;
    bool run;
    bool stop;
    bool closed;
    bool invalid_wlan;
};

static int open_io(void *context, enum cw_channel channel, bool dtls)
{
    struct stub *stub = context;
    if (channel == CW_PROBE)
        assert(!dtls);
    if (channel == CW_CONTROL) {
        assert(dtls);
        if (stub->reject_dtls)
            return -1;
    }
    if (channel == CW_DATA) {
        stub->opened_data = true;
        stub->data_uses_dtls = dtls;
    }
    return 0;
}

static void expect_element(const struct cw_message *message, uint16_t type,
                           const uint8_t *value, size_t size)
{
    struct cw_element_view found;
    assert(cw_find(message, type, &found));
    assert(found.length == size);
    assert(memcmp(found.value, value, size) == 0);
}

static int send_io(void *context, enum cw_channel channel, const uint8_t *data,
                   size_t size)
{
    struct stub *stub = context;
    if (channel == CW_DATA) {
        assert(cw_check_keepalive(data, size, stub->id));
        memcpy(stub->data, data, size);
        stub->data_buffered = true;
        return 0;
    }

    struct cw_message message;
    assert(cw_parse(data, size, &message));
    struct cw_packet *reply = &stub->reply[channel];
    cw_begin(reply, message.type + 1, message.sequence);
    switch (message.type) {
    case CW_DISCOVERY:
        expect_element(&message, CW_TUNNEL_MODE, (uint8_t[]){ 2 }, 1);
        expect_element(&message, CW_MAC_TYPE, (uint8_t[]){ 0 }, 1);
        if (++stub->discovery_count == 1) {
            reply->length = 0; /* Drop the first discovery exchange. */
            return 0;
        }
        break;
    case CW_JOIN:
        expect_element(&message, CW_SESSION_ID, stub->id, sizeof(stub->id));
        expect_element(&message, CW_LOCAL_IPV4, (uint8_t[]){ 192, 0, 2, 7 }, 4);
        expect_element(&message, CW_ECN, (uint8_t[]){ 0 }, 1);
        assert(cw_append(reply, CW_RESULT, (uint8_t[]){ 0, 0, 0, 0 }, 4));
        break;
    case CW_CONFIG_STATUS:
        expect_element(&message, CW_AC_NAME, (const uint8_t *)"lab-ac", 6);
        assert(cw_append(reply, CW_TIMERS, (uint8_t[]){ 10, 1 }, 2));
        if (++stub->configuration_requests == 1)
            return 0; /* The missing mandatory elements must force a retry. */
        assert(cw_append(reply, CW_DECRYPTION_PERIOD, (uint8_t[]){ 1, 0, 120 }, 3));
        assert(cw_append(reply, CW_IDLE_TIMEOUT, (uint8_t[]){ 0, 0, 1, 44 }, 4));
        assert(cw_append(reply, CW_FALLBACK, (uint8_t[]){ 2 }, 1));
        assert(cw_append(reply, CW_AC_IPV4_LIST, (uint8_t[]){ 192, 0, 2, 1 }, 4));
        return 0;
    case CW_CHANGE_STATE:
        expect_element(&message, CW_RESULT, (uint8_t[]){ 0, 0, 0, 0 }, 4);
        return 0;
    case CW_ECHO:
        stub->echo_count++;
        return 0;
    case CW_WLAN_CONFIG + 1:
        expect_element(&message, CW_RESULT,
                       (uint8_t[]){ 0, 0, 0, stub->invalid_wlan ? 13 : 0 }, 4);
        if (!stub->invalid_wlan)
            expect_element(&message, CW_ASSIGNED_BSSID,
                           (uint8_t[]){ 1, 1, 2, 0, 0, 0, 0, 1 }, 8);
        stub->config_responses++;
        reply->length = 0;
        return 0;
    default:
        assert(false);
    }

    uint8_t descriptor[12] = { 0 };
    descriptor[11] = stub->data_policy;
    assert(cw_append(reply, CW_AC_DESCRIPTOR, descriptor, sizeof(descriptor)));
    assert(cw_append(reply, CW_AC_NAME, "lab-ac", 6));
    assert(cw_append(reply, CW_AC_IPV4, (uint8_t[]){ 192, 0, 2, 1, 0, 0 }, 6));
    return 0;
}

static int receive_io(void *context, enum cw_channel channel, uint8_t *bytes,
                      size_t capacity, unsigned timeout)
{
    struct stub *stub = context;
    stub->time += timeout;
    if (channel == CW_DATA) {
        if (!stub->data_buffered)
            return 0;
        assert(capacity >= sizeof(stub->data));
        memcpy(bytes, stub->data, sizeof(stub->data));
        stub->data_buffered = false;
        return sizeof(stub->data);
    }

    struct cw_packet *reply = &stub->reply[channel];
    if (channel == CW_CONTROL && stub->run && reply->length == 0 &&
        stub->duplicates < 3) {
        uint8_t wlan[20] = { 1, 1 };
        wlan[17] = stub->invalid_wlan ? 1 : 0;
        wlan[19] = 'a';
        cw_begin(reply, CW_WLAN_CONFIG, stub->duplicates == 2 ? 21 : 22);
        assert(cw_append(reply, CW_ADD_WLAN, wlan, sizeof(wlan)));
        stub->duplicates++;
    }
    size_t size = reply->length;
    assert(capacity >= size);
    memcpy(bytes, reply->bytes, size);
    reply->length = 0;
    if (stub->echo_count != 0 && size != 0 && cw_get32(bytes + 8) == CW_ECHO + 1)
        stub->stop = true;
    return (int)size;
}

static int random_io(void *context, uint8_t *bytes, size_t size)
{
    struct stub *stub = context;
    memset(bytes, 0x6c, size);
    if (size == sizeof(stub->id))
        memcpy(stub->id, bytes, size);
    return 0;
}

static int address_io(void *context, uint8_t bytes[4])
{
    (void)context;
    memcpy(bytes, (uint8_t[]){ 192, 0, 2, 7 }, 4);
    return 0;
}

static uint64_t clock_io(void *context)
{
    return ((struct stub *)context)->time;
}

static bool stop_io(void *context)
{
    return ((struct stub *)context)->stop;
}

static void state_io(void *context, const char *state)
{
    if (strcmp(state, "run") == 0)
        ((struct stub *)context)->run = true;
}

static void close_io(void *context)
{
    ((struct stub *)context)->closed = true;
}

static uint32_t radio_io(void *context, const struct cw_message *message,
                         uint8_t bssid[6])
{
    assert(message->type == CW_WLAN_CONFIG);
    ((struct stub *)context)->radio_calls++;
    memcpy(bssid, (uint8_t[]){ 2, 0, 0, 0, 0, 1 }, 6);
    return 0;
}

static void lifecycle(uint8_t policy, bool reject_dtls, bool invalid_wlan)
{
    struct stub stub = {
        .data_policy = policy,
        .reject_dtls = reject_dtls,
        .invalid_wlan = invalid_wlan,
    };
    const struct cw_io io = {
        .context = &stub, .open = open_io, .send = send_io, .receive = receive_io,
        .random = random_io, .local_ipv4 = address_io, .now_ms = clock_io,
        .stopped = stop_io, .close = close_io, .state = state_io,
        .radio_config = radio_io,
    };
    const struct cw_identity identity = {
        .name = "test-wtp", .model = "test", .serial = "unit-test",
        .enterprise = 32473, .radio_types = 5,
    };
    bool connected = !reject_dtls && (policy & 6) != 0;
    assert(cw_run(&io, &identity) == (connected ? 0 : -1));
    assert(stub.discovery_count == 2 && stub.closed);
    assert(stub.configuration_requests == (reject_dtls ? 0 : 2));
    assert(stub.run == connected && stub.opened_data == connected);
    assert(stub.data_uses_dtls == (connected && (policy & 4) != 0));
    assert(stub.config_responses == (connected ? 2 : 0));
    assert(stub.radio_calls == (connected && !invalid_wlan ? 1 : 0));
}

int main(void)
{
    wire_format();
    lifecycle(2, false, false);
    lifecycle(4, false, true);
    lifecycle(0, false, false);
    lifecycle(2, true, false);
    puts("CAPWAP core tests passed");
    return 0;
}
