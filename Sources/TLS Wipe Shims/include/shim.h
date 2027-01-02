#ifndef SWIFT_TLS_WIPE_SHIM_H
#define SWIFT_TLS_WIPE_SHIM_H

#include <stddef.h>
#include <stdint.h>

/* What the process wiped, as the linker's --wrap of swift_cpu_secret_wipe_v1 saw it. Glibc only. */
unsigned int swift_tls_wipe_count_v1(void);
unsigned long long swift_tls_wipe_length_v1(unsigned int index);
/* The bytes as they were before the wipe, at most `capacity` of them. */
void swift_tls_wipe_bytes_v1(unsigned int index, unsigned char* bytes, unsigned long long capacity);
/* 1 where every byte was zero after the wipe. */
int swift_tls_wipe_cleared_v1(unsigned int index);
/* The mangled name of the `frame`th function on the stack of the wipe, its direct caller first; "" past the last one
   and for a function outside the executable. */
const char* swift_tls_wipe_caller_v1(unsigned int index, unsigned int frame);
/* The Swift runtime's demangler. The caller frees the answer; NULL for a name that is not Swift's. */
char* swift_demangle(const char* name, size_t length, char* buffer, size_t* size, uint32_t flags);

#endif
