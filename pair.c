//              ---- pair.c ----
// this source code (making up part of remote)
// is copyright 2026 Scott Parlane
// SPDX-License-Identifier: GPL-3.0-only

// Two machines that don't know each other's keys yet. Both show a number, and their user says if it's the same.
//
// Someone in between has a connection to each of them, with a key of their own, so what the number's made from is different. They can't
// try keys until it's the same: the one that was connected to picks some random numbers and says what their hash is, then the
// other one says its own, and only then does the first say what they were. So whoever's in between has to have chosen
// theirs before they can know what either number will be, and gets one guess

#include <string.h>

#include <psa/crypto.h>

#include "remote.h"

#define RANDOM_SIZE 32
#define SECRET_SIZE 32

typedef struct {
	const void *data;
	size_t size;
} part;

static bool random_bytes(uint8_t *to, size_t size){
	crypto_lock();
	const bool ok = psa_generate_random(to, size) == PSA_SUCCESS;
	crypto_unlock();
	return ok;
}

static bool hash(const part *parts, size_t count, uint8_t to[ID_SIZE]){
	psa_hash_operation_t h = PSA_HASH_OPERATION_INIT;
	size_t length = 0;
	crypto_lock();
	bool ok = psa_hash_setup(&h, PSA_ALG_SHA_256) == PSA_SUCCESS;
	for(size_t i = 0; ok && i < count; i++){
		ok = psa_hash_update(&h, parts[i].data, parts[i].size) == PSA_SUCCESS;
	}
	ok = ok && psa_hash_finish(&h, to, ID_SIZE, &length) == PSA_SUCCESS && length == ID_SIZE;
	psa_hash_abort(&h);
	crypto_unlock();
	return ok;
}

bool pair_number(connection *l, bool server, unsigned *number){
	static const char promise_name[] = "remote pair 1", number_name[] = "remote number 1", secret_name[] = "EXPORTER-remote-pair-1";
	uint8_t ours[RANDOM_SIZE], theirs[RANDOM_SIZE], secret[SECRET_SIZE], promise[ID_SIZE], promised[ID_SIZE], result[ID_SIZE];
	// (only the two ends of this connection have this)
	if(!link_secret(l, secret_name, secret, sizeof(secret)) || !random_bytes(ours, sizeof(ours))){
		return false;
	}
	const uint8_t *first = server ? ours : theirs, *second = server ? theirs : ours;
	const part promises[] = { { promise_name, sizeof(promise_name) }, { first, RANDOM_SIZE }, { secret, sizeof(secret) } };
	if(server){
		if(!hash(promises, 3, promise) || !link_write(l, promise, sizeof(promise)) || !link_read(l, theirs, sizeof(theirs))
		   || !link_write(l, ours, sizeof(ours))){
			return false;
		}
	}else if(!link_read(l, promised, sizeof(promised)) || !link_write(l, ours, sizeof(ours)) || !link_read(l, theirs, sizeof(theirs))
	   || !hash(promises, 3, promise) || memcmp(promise, promised, sizeof(promise)) != 0){
		return false;
	}
	const part all[] = {
		{ number_name, sizeof(number_name) },
		{ server ? l->ours : l->id, ID_SIZE }, { server ? l->id : l->ours, ID_SIZE },
		{ first, RANDOM_SIZE }, { second, RANDOM_SIZE },
		{ secret, sizeof(secret) },
	};
	if(!hash(all, sizeof(all) / sizeof(all[0]), result)){
		return false;
	}
	uint64_t value = 0;
	for(size_t i = 0; i < 8; i++){
		value = value << 8 | result[i];
	}
	*number = value % NUMBERS;
	return true;
}

bool pair_agree(connection *l, bool yes, unsigned *port){
	const uint8_t ours[3] = { yes ? 'y' : 'n', *port >> 8, *port & 0xFF };
	uint8_t theirs[3];
	if(!link_write(l, ours, sizeof(ours)) || !yes || !link_read(l, theirs, sizeof(theirs)) || theirs[0] != 'y'){
		return false;
	}
	*port = theirs[1] << 8 | theirs[2];
	return *port != 0;
}
