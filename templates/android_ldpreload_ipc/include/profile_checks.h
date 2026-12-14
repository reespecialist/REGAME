#ifndef REGAME_PROFILE_CHECKS_H
#define REGAME_PROFILE_CHECKS_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* Replace these sample entries with verified .text instruction words for your target build.
   Never include ASLR-dependent data or GOT pointers here. */
typedef struct {
    uint32_t offset;
    uint32_t words[4];
} RegameCodeCheck;

static inline int regame_profile_matches(const unsigned char* base,
                                         const RegameCodeCheck* checks,
                                         size_t count) {
    if (!base) return 0;
    for (size_t i = 0; i < count; i++) {
        if (memcmp(base + checks[i].offset, checks[i].words, 16) != 0) {
            return 0;
        }
    }
    return 1;
}

#endif /* REGAME_PROFILE_CHECKS_H */
