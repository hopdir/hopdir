// The direct way to a computer from any network (ADR 0095).
// Written by hand to match src/ffi.rs.
#pragma once

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/// Told once how hopdir_link_open ended: the local port, or 0 and why (valid
/// during the call only). Called on any thread.
typedef void (*hopdir_link_done)(void *context, uint16_t port, const char *error);

/// This process's public key, hex. Free it with hopdir_link_free.
char *hopdir_link_key(void);
void hopdir_link_free(char *string);

/// Links to the computer with the key `node`, through `relay` (may be NULL)
/// and `addresses` (one per line, may be NULL). `context` must be usable from
/// any thread.
void hopdir_link_open(const char *node, const char *relay, const char *addresses,
                      void *context, hopdir_link_done done);

/// Closes the link at the local port, if there is one.
void hopdir_link_close(uint16_t port);

/// Whether the link at the local port runs on a direct path now: 1 if so, 0 if
/// it goes through the relay, -1 if there is no such link.
int32_t hopdir_link_is_direct(uint16_t port);

/// The app came to the front, or the network changed.
void hopdir_link_network_changed(void);

#ifdef __cplusplus
}
#endif
