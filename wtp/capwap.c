#include "capwap.h"

#include <string.h>

enum { CW_CONTROL_HEADER = 8, CW_ELEMENTS_OFFSET = 16, CW_FRAGMENT = 0x80,
       CW_LAST = 0x40, CW_K = 0x08, CW_FRAGMENT_LIFETIME_MS = 15000 };

uint16_t cw_get16(const uint8_t *bytes)
{
    return (uint16_t)((uint16_t)bytes[0] << 8 | bytes[1]);
}

uint32_t cw_get32(const uint8_t *bytes)
{
    return (uint32_t)cw_get16(bytes) << 16 | cw_get16(bytes + 2);
}

void cw_put16(uint8_t *bytes, uint16_t value)
{
    bytes[0] = (uint8_t)(value >> 8);
    bytes[1] = (uint8_t)value;
}

void cw_put32(uint8_t *bytes, uint32_t value)
{
    cw_put16(bytes, (uint16_t)(value >> 16));
    cw_put16(bytes + 2, (uint16_t)value);
}

void cw_begin(struct cw_packet *packet, uint32_t type, uint8_t sequence)
{
    memset(packet->bytes, 0, CW_ELEMENTS_OFFSET);
    packet->bytes[1] = 2 << 3;
    cw_put32(packet->bytes + CW_HEADER, type);
    packet->bytes[12] = sequence;
    cw_put16(packet->bytes + 13, 3);
    packet->length = CW_ELEMENTS_OFFSET;
}

bool cw_append(struct cw_packet *packet, uint16_t type, const void *value,
               size_t size)
{
    if (packet->length > CW_MAX - 4 || size > CW_MAX - packet->length - 4)
        return false;

    uint8_t *element = packet->bytes + packet->length;
    cw_put16(element, type);
    cw_put16(element + 2, (uint16_t)size);
    if (size != 0)
        memcpy(element + 4, value, size);
    packet->length += size + 4;
    cw_put16(packet->bytes + 13, (uint16_t)(packet->length - 13));
    return true;
}

bool cw_next(const uint8_t **cursor, size_t *remaining,
             struct cw_element_view *element)
{
    if (*remaining < 4)
        return false;

    size_t size = cw_get16(*cursor + 2);
    if (size > *remaining - 4)
        return false;

    element->type = cw_get16(*cursor);
    element->value = *cursor + 4;
    element->length = size;
    *cursor += size + 4;
    *remaining -= size + 4;
    return true;
}

bool cw_find(const struct cw_message *message, uint16_t type,
             struct cw_element_view *element)
{
    const uint8_t *cursor = message->elements;
    size_t remaining = message->length;
    while (cw_next(&cursor, &remaining, element)) {
        if (element->type == type)
            return true;
    }
    return false;
}

static size_t header_length(const uint8_t *bytes, size_t size)
{
    if (size < CW_HEADER || size > CW_MAX || bytes[0] != 0)
        return 0;
    size_t length = (size_t)(bytes[1] >> 3) * 4;
    return length >= CW_HEADER && length <= size ? length : 0;
}

static bool parse_control(const uint8_t *bytes, size_t size,
                          struct cw_message *message)
{
    if (size < CW_CONTROL_HEADER || cw_get16(bytes + 5) != size - 5)
        return false;

    const uint8_t *cursor = bytes + CW_CONTROL_HEADER;
    size_t remaining = size - CW_CONTROL_HEADER;
    struct cw_element_view element;
    while (remaining != 0) {
        if (!cw_next(&cursor, &remaining, &element))
            return false;
    }

    *message = (struct cw_message){
        .type = cw_get32(bytes),
        .sequence = bytes[4],
        .elements = bytes + CW_CONTROL_HEADER,
        .length = size - CW_CONTROL_HEADER,
    };
    return message->type != 0;
}

bool cw_parse(const uint8_t *bytes, size_t size, struct cw_message *message)
{
    size_t header = header_length(bytes, size);
    if (header == 0 || (bytes[3] & (CW_FRAGMENT | CW_K)) != 0)
        return false;
    return parse_control(bytes + header, size - header, message);
}

bool cw_ingest(struct cw_reassembly *assembly, const uint8_t *bytes, size_t size,
               uint64_t now, struct cw_message *message)
{
    size_t header = header_length(bytes, size);
    if (header == 0 || (bytes[3] & CW_K) != 0)
        return false;
    if ((bytes[3] & CW_FRAGMENT) == 0)
        return parse_control(bytes + header, size - header, message);

    size_t offset = cw_get16(bytes + 6) & 0xfff8u;
    size_t count = size - header;
    bool last = (bytes[3] & CW_LAST) != 0;
    if (count == 0 || offset + count > CW_MAX - CW_HEADER ||
        (!last && count % 8 != 0))
        return false;

    uint16_t id = cw_get16(bytes + 4);
    if (!assembly->active || now >= assembly->expires) {
        memset(assembly->received, 0, sizeof(assembly->received));
        assembly->total = 0;
        assembly->high = 0;
        assembly->id = id;
        assembly->expires = now + CW_FRAGMENT_LIFETIME_MS;
        assembly->active = true;
    }
    if (id != assembly->id)
        return false;

    size_t end = offset + count;
    if ((assembly->total != 0 && end > assembly->total) ||
        (last && (end < assembly->high ||
                  (assembly->total != 0 && assembly->total != end)))) {
        assembly->active = false;
        return false;
    }

    for (size_t block = offset / 8; block <= (end - 1) / 8; ++block) {
        uint8_t mask = (uint8_t)(1u << (block % 8));
        if ((assembly->received[block / 8] & mask) != 0)
            return false;
    }
    for (size_t block = offset / 8; block <= (end - 1) / 8; ++block)
        assembly->received[block / 8] |= (uint8_t)(1u << (block % 8));

    memcpy(assembly->bytes + offset, bytes + header, count);
    if (end > assembly->high)
        assembly->high = end;
    if (last)
        assembly->total = end;
    if (assembly->total == 0)
        return false;
    for (size_t block = 0; block <= (assembly->total - 1) / 8; ++block) {
        if ((assembly->received[block / 8] & (1u << (block % 8))) == 0)
            return false;
    }

    assembly->active = false;
    return parse_control(assembly->bytes, assembly->total, message);
}

void cw_make_keepalive(uint8_t packet[CW_KEEPALIVE],
                       const uint8_t session[CW_SESSION])
{
    memset(packet, 0, CW_KEEPALIVE);
    packet[1] = 2 << 3;
    packet[3] = CW_K;
    cw_put16(packet + 8, CW_KEEPALIVE - CW_HEADER);
    cw_put16(packet + 10, CW_SESSION_ID);
    cw_put16(packet + 12, CW_SESSION);
    memcpy(packet + 14, session, CW_SESSION);
}

bool cw_check_keepalive(const uint8_t *packet, size_t size,
                        const uint8_t session[CW_SESSION])
{
    uint8_t expected[CW_KEEPALIVE];
    cw_make_keepalive(expected, session);
    return size == sizeof(expected) && memcmp(packet, expected, size) == 0;
}
