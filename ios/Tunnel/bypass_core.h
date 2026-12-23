#include <stdint.h>

/// Starts the proxy on 127.0.0.1; its port, or 0 when it could not start.
uint16_t bypass_start(const char *_Nonnull log_path);
void bypass_stop(void);
