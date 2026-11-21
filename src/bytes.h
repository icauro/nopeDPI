#ifndef NOPEDPI_BYTES_H
#define NOPEDPI_BYTES_H

#include <stddef.h>
#include <stdint.h>

// Big-endian fields, as used by IP, TCP, UDP, TLS and DNS.
static inline unsigned read_u16(const uint8_t *bytes)
{
    return (unsigned)bytes[0] << 8 | bytes[1];
}

static inline void write_u16(uint8_t *bytes, size_t value)
{
    bytes[0] = (uint8_t)(value >> 8);
    bytes[1] = (uint8_t)value;
}

static inline uint32_t read_u32(const uint8_t *bytes)
{
    return (uint32_t)read_u16(bytes) << 16 | read_u16(bytes + 2);
}

static inline void write_u32(uint8_t *bytes, uint32_t value)
{
    write_u16(bytes, value >> 16);
    write_u16(bytes + 2, value & 0xffff);
}

#endif
