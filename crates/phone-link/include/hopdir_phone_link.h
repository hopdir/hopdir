// The way to a computer from any network (ADR 0095, ADR 0106).
// Written by hand to match src/ffi.rs.
#pragma once

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/// Told once how hopdir_link_open ended: the local port, or 0 and why (valid
/// during the call only). Called on any thread.
typedef void (*hopdir_link_done)(void *context, uint16_t port, const char *error);

/// Every string this library returns is freed with hopdir_link_free.

/// A new secret key, hex, for the device's secure storage. Not in use before
/// hopdir_link_use.
char *hopdir_link_new_secret(void);

/// Uses the key `secret` from now on: 1, or 0 if it is not one. Another key
/// than before closes every link.
int32_t hopdir_link_use(const char *secret);

/// The public key in use, hex.
char *hopdir_link_key(void);

/// The bearer token of requests over the links.
char *hopdir_link_token(void);

/// The signature of `message` with the key in use, hex.
char *hopdir_link_sign(const char *message);

/// One step of confirming devices (ADR 0107; see src/trust.rs): `keeper` is
/// what the last step returned under that name (may be NULL), `input` and the
/// answer are JSON. Pure: keeps nothing itself, but signs with the key in use.
char *hopdir_link_trust(const char *keeper, const char *input);

void hopdir_link_free(char *string);

/// Links to the computer with the key `node`, through `relay` (may be NULL)
/// and `addresses` (one per line, may be NULL). `context` must be usable from
/// any thread.
void hopdir_link_open(const char *node, const char *relay, const char *addresses,
                      void *context, hopdir_link_done done);

/// Closes the link at the local port, if there is one.
void hopdir_link_close(uint16_t port);

/// How the link at the local port runs now: 0 through the relay, 1 directly,
/// 2 directly on one network, -1 if there is no such link.
int32_t hopdir_link_way(uint16_t port);

/// Serves `path` of the link at the local port to a TV on the network where
/// this device has the address `on`. A `path` that ends with a slash shares
/// the files below it. The address for the player, to be completed with a
/// name, or NULL if it cannot. Not to be called from a callback.
char *hopdir_link_share(uint16_t port, const char *path, const char *on);

/// Ends the share, if there is one.
void hopdir_link_unshare(void);

/// The app came to the front, or the network changed.
void hopdir_link_network_changed(void);

#ifdef __cplusplus
}
#endif
