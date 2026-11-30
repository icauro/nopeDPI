#ifndef NOPEDPI_AUTOSTART_H
#define NOPEDPI_AUTOSTART_H

#include <stdbool.h>

// Starting the tray program at sign-in. It needs administrator rights, which
// a Run registry entry cannot give without a UAC prompt, so a Task Scheduler
// task starts it with the highest privileges instead. Call these on a thread
// that initialized COM.

bool autostart_enabled(void);
// Creates or removes the task. Returns false and logs when that failed.
bool set_autostart(bool enable);

#endif
