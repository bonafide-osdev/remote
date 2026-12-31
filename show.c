//              ---- show.c ----
// this source code (making up part of remote)
// is copyright 2026 Scott Parlane
// SPDX-License-Identifier: GPL-3.0-only

// Show another machine's windows on this one's screen, and connect again whenever that stops

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>

#include <auth/auth.h>
#include <graphics/engine.h>

#include "carry.h"

#define TRY_EVERY 3 // seconds

// Returns whether to try again
static bool show_once(connection *l, our_key *key, const machine *m, bool *said){
	struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(m->port) };
	if(inet_pton(AF_INET, m->address, &a.sin_addr) != 1){
		printf("remote: %s isn't an address\n", m->address);
		return false;
	}
	const cap_id engine = auth_get_service(GRAPHICS_SERVICE);
	if(engine.id == CAP_ALL){
		printf("remote: there's nothing to show windows with. (Start BFOS in a graphics mode)\n");
		return false;
	}
	const int fd = socket(AF_INET, SOCK_STREAM, 0);
	const char *why = NULL;
	if(fd < 0 || connect(fd, (struct sockaddr *)&a, sizeof(a)) != 0){
		why = "can't connect to it";
		if(fd >= 0){
			close(fd);
		}
	}else if(!link_start(l, fd, false, key, NULL, m->id)){
		why = "it isn't that machine, or it doesn't know this one";
	}else if(!carry_hello(l, false)){
		link_end(l);
		why = "it doesn't let this one in";
	}
	if(why != NULL){
		cap_destroy(engine);
		if(!*said){
			printf("remote: %s. Trying until it works (ctrl-C stops)\n", why);
			fflush(stdout);
			*said = true;
		}
		return true;
	}
	printf("remote: showing the windows of '%s'\n", m->name);
	fflush(stdout);
	const bool ours = carry(l, engine, NULL);
	printf(ours ? "remote: this screen doesn't show us any more\n" : "remote: '%s' has gone\n", m->name);
	fflush(stdout);
	*said = false;
	return !ours;
}

int show(const char *name, const char *address){
	static our_key key;
	static known_list known;
	static connection l;
	if(!key_get(&key) || !known_get(&known)){
		return 1;
	}
	const machine *found = known_named(&known, name);
	if(found == NULL){
		printf("remote: there's no '%s'. (See remote list, and remote pair)\n", name);
		return 1;
	}
	machine m = *found;
	if(address != NULL){
		snprintf(m.address, sizeof(m.address), "%s", address);
	}
	for(bool said = false; show_once(&l, &key, &m, &said);){
		sleep(TRY_EVERY);
	}
	return 1;
}
