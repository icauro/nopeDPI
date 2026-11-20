#ifndef NOPEDPI_BYTES_H
#define NOPEDPI_BYTES_H

#include <stddef.h>
#include <stdint.h>

// Big-endian 16-bit fields, as used by IPv4, TCP, TLS and DNS.
static inline unsigned read_u16(const uint8_t *bytes)
{
    return (unsigned)bytes[0] << 8 | bytes[1];
}

static inline void write_u16(uint8_t *bytes, size_t value)
{
    bytes[0] = (uint8_t)(value >> 8);
    bytes[1] = (uint8_t)value;
}

#endif
