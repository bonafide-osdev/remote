//              ---- carry.c ----
// this source code (making up part of remote)
// is copyright 2026 Scott Parlane
// SPDX-License-Identifier: GPL-3.0-only

// What's said over a connection: a few bytes that say what's next and how long it is, and then that. It's what a viewer and a
// session say to each other (see graphics/session.h), and every few seconds that we're still here, as otherwise nobody would
// know if the other machine was turned off

#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <graphics/engine.h>

#include "carry.h"

#define SAY_EVERY 5 // seconds
#define GONE_AFTER 20
#define TURN 250 // (ms)

enum { KIND_HELLO = 1, KIND_DATA, KIND_HERE };

typedef struct {
	uint8_t kind;
	uint8_t length[2];
} head;

typedef union {
	graphics_data packet;
	uint8_t room[sizeof(graphics_data) + GRAPHICS_DATA_MAX];
} data_packet;

struct carrying {
	connection *l;
	cap_id cap;
	bool (*allowed)(const connection *l);
	pthread_mutex_t writing; // (one message at a time)
	pthread_mutex_t lock; // (for the rest)
	pthread_cond_t taken;
	int waiting; // how many packets the cap's end hasn't taken yet
	bool over;
	bool cap_first; // (it's why)
	data_packet in;
};

static bool put_message(connection *l, uint8_t kind, const void *data, size_t length){
	uint8_t all[sizeof(head) + GRAPHICS_DATA_MAX];
	const head h = { kind, { length >> 8, length & 0xFF } };
	memcpy(all, &h, sizeof(h));
	memcpy(all + sizeof(h), data, length);
	return link_write(l, all, sizeof(h) + length);
}

// Returns its length, or -1
static int get_message(connection *l, uint8_t *kind, void *data, size_t max){
	head h;
	if(!link_read(l, &h, sizeof(h))){
		return -1;
	}
	const size_t length = h.length[0] << 8 | h.length[1];
	*kind = h.kind;
	return (length <= max && link_read(l, data, length)) ? (int)length : -1;
}

bool carry_hello(connection *l, bool server){
	const uint8_t ours = CARRY_VERSION;
	uint8_t theirs = 0, kind = 0;
	l->until = link_now() + HANDSHAKE_TIME;
	const bool ok = (server || put_message(l, KIND_HELLO, &ours, 1)) && get_message(l, &kind, &theirs, 1) == 1 && kind == KIND_HELLO
		&& (!server || put_message(l, KIND_HELLO, &ours, 1));
	if(ok && theirs != ours){
		printf("remote: that machine has version %u of this, and we have %u\n", theirs, ours);
	}
	return ok && theirs == ours;
}

// Everyone stops, whatever they're waiting for
static void end(struct carrying *c, bool cap_first){
	pthread_mutex_lock(&c->lock);
	if(!c->over){
		c->over = true;
		c->cap_first = cap_first;
		c->l->stop = true;
		cap_destroy(c->cap);
		pthread_cond_broadcast(&c->taken);
	}
	pthread_mutex_unlock(&c->lock);
}

static bool put(struct carrying *c, uint8_t kind, const void *data, size_t length){
	pthread_mutex_lock(&c->writing);
	const bool ok = put_message(c->l, kind, data, length);
	pthread_mutex_unlock(&c->writing);
	return ok;
}

// From the network to the cap
static void *bring(void *arg){
	struct carrying *c = arg;
	while(1){
		uint8_t kind;
		const int length = get_message(c->l, &kind, c->in.packet.data, GRAPHICS_DATA_MAX);
		if(length < 0 || (kind != KIND_DATA && kind != KIND_HERE)){
			break;
		}
		c->l->until = link_now() + GONE_AFTER;
		if(kind == KIND_HERE || length == 0){
			continue;
		}
		pthread_mutex_lock(&c->lock);
		while(c->waiting == GRAPHICS_DATA_WAITING && !c->over){
			pthread_cond_wait(&c->taken, &c->lock);
			c->l->until = link_now() + GONE_AFTER; // (that wasn't the network's fault)
		}
		c->waiting++;
		// (with the lock, so that it isn't another cap by now)
		c->in.packet.header = (graphics_packet){ GRAPHICS_DATA, length };
		const bool over = c->over, ok = !over && ipc_reply(c->cap, &c->in, sizeof(c->in.packet.header) + length, NULL, 0);
		pthread_mutex_unlock(&c->lock);
		if(!ok){
			end(c, !over);
			return NULL;
		}
	}
	end(c, false);
	return NULL;
}

static void *say_here(void *arg){
	struct carrying *c = arg;
	for(int turn = 1; ; turn++){
		usleep(TURN * 1000);
		pthread_mutex_lock(&c->lock);
		const bool over = c->over;
		pthread_mutex_unlock(&c->lock);
		if(over){
			return NULL;
		}
		if(turn % (SAY_EVERY * 1000 / TURN) == 0 && ((c->allowed != NULL && !c->allowed(c->l)) || !put(c, KIND_HERE, "", 0))){
			end(c, false);
			return NULL;
		}
	}
}

// And from the cap to the network
static void take(struct carrying *c){
	data_packet *p = malloc(sizeof(*p));
	bool ok = (p != NULL);
	while(ok){
		cap_id from = c->cap, cap = { 0 };
		const size_t size = ipc_recv(&from, p, sizeof(*p), &cap, 1, true);
		if(cap.id != 0){
			cap_destroy(cap); // (nobody should)
		}
		if(size == 0){
			end(c, true);
			break;
		}
		if(size == sizeof(p->packet.header) && p->packet.header.type == GRAPHICS_TAKEN){
			pthread_mutex_lock(&c->lock);
			c->waiting -= (c->waiting > 0);
			pthread_cond_signal(&c->taken);
			pthread_mutex_unlock(&c->lock);
		}else if(size > sizeof(p->packet.header) && p->packet.header.type == GRAPHICS_DATA){
			graphics_packet done = { GRAPHICS_TAKEN, 0 };
			ok = put(c, KIND_DATA, p->packet.data, size - sizeof(p->packet.header));
			pthread_mutex_lock(&c->lock);
			if(!c->over){
				ipc_reply(c->cap, &done, sizeof(done), NULL, 0); // (if it's gone, we'll hear)
			}
			pthread_mutex_unlock(&c->lock);
		}
	}
	free(p);
	end(c, false);
}

bool carry(connection *l, cap_id cap, bool (*allowed)(const connection *l)){
	struct carrying *c = calloc(1, sizeof(*c));
	pthread_t threads[2];
	int made = 0;
	bool cap_first = false;
	if(c != NULL){
		c->l = l;
		c->cap = cap;
		c->allowed = allowed;
		pthread_mutex_init(&c->writing, NULL);
		pthread_mutex_init(&c->lock, NULL);
		pthread_cond_init(&c->taken, NULL);
		l->until = link_now() + GONE_AFTER;
		made += (pthread_create(&threads[0], NULL, bring, c) == 0);
		made += (made == 1 && pthread_create(&threads[1], NULL, say_here, c) == 0);
		if(made == 2){
			take(c);
		}
		end(c, false);
		for(int i = 0; i < made; i++){
			pthread_join(threads[i], NULL);
		}
		cap_first = c->cap_first;
		pthread_cond_destroy(&c->taken);
		pthread_mutex_destroy(&c->lock);
		pthread_mutex_destroy(&c->writing);
		free(c);
	}else{
		cap_destroy(cap);
	}
	if(made < 2){
		printf("remote: there's no memory for a connection\n");
	}
	link_end(l);
	return cap_first;
}
