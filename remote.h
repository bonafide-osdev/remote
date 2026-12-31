//              ---- remote.h ----
// this source code (making up part of remote)
// is copyright 2026 Scott Parlane
// SPDX-License-Identifier: GPL-3.0-only

#ifndef _REMOTE_H
#define _REMOTE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <time.h>
#include <pthread.h>

#include <mbedtls/pk.h>
#include <mbedtls/ssl.h>
#include <mbedtls/x509_crt.h>

// Everyone has a port of their own, for their other machines. Pairing's is for whoever's doing that
#define PORT_FIRST 5900 // (and add the user's number)
#define PORT_PAIR 5899

#define ID_SIZE 32 // (SHA-256's)
#define NAME_MAX_REMOTE 32
#define ADDRESS_MAX 16
#define KNOWN_MAX 64

// ---- keys.c: this machine's key for this user, and those of their others ----

typedef struct {
	mbedtls_pk_context pk;
	mbedtls_x509_crt certificate; // (TLS has to have one. It only says what the key is, and is made each time)
	uint8_t id[ID_SIZE]; // the public half's SHA-256
} our_key;

// Another machine that's allowed to connect to us, or be connected to
typedef struct {
	char name[NAME_MAX_REMOTE];
	char address[ADDRESS_MAX];
	unsigned port;
	uint8_t id[ID_SIZE];
} machine;

typedef struct {
	size_t count;
	machine machines[KNOWN_MAX];
} known_list;

// These say what's wrong, if they return false
bool key_get(our_key *key); // (it's made if there isn't one)
void key_free(our_key *key); // (and nothing's left of it in memory)
bool key_id(const mbedtls_pk_context *pk, uint8_t id[ID_SIZE]);
bool known_get(known_list *known);
bool known_put(const known_list *known);
bool known_name_ok(const char *name);
// Add one, or change the one that has this name or key. false: there's no room
bool known_add(known_list *known, const machine *m);
const machine *known_find(const known_list *known, const uint8_t id[ID_SIZE]); // NULL: it isn't there
const machine *known_named(const known_list *known, const char *name);
bool on_get(void);
bool on_put(bool on);

// ---- link.c: an encrypted connection, to someone who's proved which key they have ----

#define LINK_IN 16384
#define LINK_OUT 65536 // (there has to be room for more than one of TLS's messages, which are up to 16 KB and a bit)

// One thread can read while another writes
typedef struct {
	int fd;
	const known_list *known; // who it can be (NULL: anyone, as we're pairing)
	const uint8_t *wanted; // it has to be this one (NULL: any of those)
	const uint8_t *ours;
	uint8_t id[ID_SIZE]; // whose key they have
	bool allowed;
	volatile time_t until; // when to give up (link_now's, or 0: never)
	volatile bool stop; // give up now
	mbedtls_ssl_config config;
	mbedtls_ssl_context ssl;
	pthread_mutex_t sending; // (whoever's sending what's in out)
	size_t in_at, in_size, out_size;
	uint8_t in[LINK_IN], out[LINK_OUT];
} connection;

#define HANDSHAKE_TIME 10 // seconds

time_t link_now(void); // (seconds. It's never 0)

// Prove who we are, and find out who they are. server: they connected to us. fd is closed if it fails
bool link_start(connection *l, int fd, bool server, our_key *key, const known_list *known, const uint8_t *wanted);
void link_end(connection *l);
bool link_read(connection *l, void *to, size_t size); // all of it, before l->until
bool link_write(connection *l, const void *from, size_t size);
int link_read_some(connection *l, void *to, size_t max); // as much as there is, and at least 1. 0 or less: it's ended
// Something that only these ends know. (For everything else that uses mbedTLS: it can only do one thing at a time)
bool link_secret(connection *l, const char *name, uint8_t *to, size_t size);
void crypto_lock(void);
void crypto_unlock(void);

// ---- pair.c ----

#define NUMBERS 1000000 // how many different ones could be shown

// Work out the number to show. (Someone in between would have a different one at each end)
bool pair_number(connection *l, bool server, unsigned *number);
// Tell them if our user said yes, and find out if theirs did. *port is ours, and then theirs
bool pair_agree(connection *l, bool yes, unsigned *port);

// ---- serve.c, show.c: (these are only for BFOS) ----

// Wait for the others, until it's off. Returns main's result
int serve(void);
// Show another's windows here, until that's stopped
int show(const char *name, const char *address);

#endif
