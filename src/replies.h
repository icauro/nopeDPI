#ifndef NOPEDPI_REPLIES_H
#define NOPEDPI_REPLIES_H

#include "divert.h"

int start_reply_capture(void);
// Counts replies on this outbound connection for the next 30 seconds.
void watch_reply(const PacketInfo *info);
int stop_reply_capture(void);

#endif
