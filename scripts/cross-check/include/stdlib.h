/* Stub for cross-target `cargo check` only (ADR 0016). Never linked. */
#pragma once
#include <stddef.h>
void abort(void);
void *malloc(size_t n);
void *calloc(size_t n, size_t size);
void *realloc(void *p, size_t n);
void free(void *p);
#ifdef _MSC_VER
/* MSVC declares the byte-swap intrinsics in stdlib.h. */
unsigned short _byteswap_ushort(unsigned short v);
unsigned long _byteswap_ulong(unsigned long v);
unsigned long long _byteswap_uint64(unsigned long long v);
#endif
