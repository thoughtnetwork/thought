#ifndef THOUGHT_MLDSA_CONFIG_H
#define THOUGHT_MLDSA_CONFIG_H

#include <stddef.h>

#define MLD_CONFIG_PARAMETER_SET 65
#define MLD_CONFIG_NAMESPACE_PREFIX thought_mldsa65
#define MLD_CONFIG_NO_ASM
#define MLD_CONFIG_NO_RANDOMIZED_API
#define MLD_CONFIG_CUSTOM_ZEROIZE

static inline void mld_zeroize(void *ptr, size_t len)
{
    volatile unsigned char *p = (volatile unsigned char *)ptr;
    while (len--) {
        *p++ = 0;
    }
}

#endif /* THOUGHT_MLDSA_CONFIG_H */
