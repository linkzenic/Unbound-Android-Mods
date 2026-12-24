#pragma once

// C11 timespec_get is provided by Bionic only from API 29. Keep native mods
// compatible with the port's API 24 baseline using its existing POSIX clock.
#if defined(__ANDROID__) && __ANDROID_API__ < 29
#include <time.h>
#ifndef TIME_UTC
#define TIME_UTC 1
#endif
static inline int unbound_mod_timespec_get(struct timespec* value, int base) {
    if (value == 0 || base != TIME_UTC) return 0;
    return clock_gettime(CLOCK_REALTIME, value) == 0 ? TIME_UTC : 0;
}
#define timespec_get unbound_mod_timespec_get
#endif
