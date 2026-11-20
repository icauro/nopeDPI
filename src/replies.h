#ifndef NOPEDPI_REPLIES_H
#define NOPEDPI_REPLIES_H

#include <stddef.h>
#include <stdint.h>

int start_reply_capture(void);
void watch_discord_reply(const uint8_t *packet, size_t size);
int stop_reply_capture(void);

#endif
