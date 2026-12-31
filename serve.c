//              ---- serve.c ----
// this source code (making up part of remote)
// is copyright 2026 Scott Parlane
// SPDX-License-Identifier: GPL-3.0-only

// Wait for the user's other machines, and show them this one's windows. Only those with a key that's known get to say anything

#include <errno.h>
#include <poll.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>

#include <graphics/ge.h>
#include <graphics/session.h>

#include "carry.h"

#define PROVING_MAX 4 // how many can be saying who they are at once
#define SHOWN_MAX 8 // and how many can be looking
#define TURN 1000 // (ms)

static our_key key;
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER; // (for these two)
static int proving = 0, shown = 0;

static void count(int *which, int change){
	pthread_mutex_lock(&lock);
	*which += change;
	pthread_mutex_unlock(&lock);
}

// Can they (still) ? So forgetting a machine, or turning this off, ends what it has now too
static bool allowed(const connection *l){
	known_list *known = malloc(sizeof(*known));
	const bool ok = known != NULL && on_get() && known_get(known) && known_find(known, l->id) != NULL;
	free(known);
	return ok;
}

static void show_them(connection *l, const char *name){
	graphics_packet view = { SESSION_VIEW, 0 };
	const cap_id session = ge_find_session();
	if(session.id == CAP_ALL || !ipc_reply(session, &view, sizeof(view), NULL, 0)){
		printf("REMOTE: there's no session to show '%s'\n", name);
		link_end(l);
		return;
	}
	printf("REMOTE: '%s' is looking at our windows\n", name);
	carry(l, session, allowed);
	printf("REMOTE: '%s' isn't looking any more\n", name);
}

static void *client(void *arg){
	const int fd = *(int *)arg;
	connection *l = malloc(sizeof(*l));
	known_list *known = malloc(sizeof(*known));
	char name[NAME_MAX_REMOTE] = "";
	free(arg);
	if(l == NULL || known == NULL || !known_get(known)){
		close(fd);
	}else if(link_start(l, fd, true, &key, known, NULL)){
		strcpy(name, known_find(known, l->id)->name); // (it was found, or this would have failed)
	}
	l = (l != NULL && name[0] != '\0') ? l : (free(l), NULL);
	free(known);
	if(l != NULL && !carry_hello(l, true)){
		link_end(l);
		free(l);
		l = NULL;
	}
	pthread_mutex_lock(&lock);
	proving--;
	const bool room = l != NULL && shown < SHOWN_MAX;
	shown += room;
	pthread_mutex_unlock(&lock);
	if(l != NULL && !room){
		link_end(l);
	}else if(l != NULL){
		show_them(l, name);
		count(&shown, -1);
	}
	free(l);
	return NULL;
}

static void take_one(int fd){
	pthread_t thread;
	int *arg = malloc(sizeof(*arg));
	count(&proving, 1);
	if(arg != NULL){
		*arg = fd;
		if(pthread_create(&thread, NULL, client, arg) == 0){
			pthread_detach(thread);
			return;
		}
		free(arg);
	}
	count(&proving, -1);
	close(fd);
}

int serve(void){
	struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(PORT_FIRST + getuid()) };
	if(!on_get()){
		return 0; // (a session asks each time it starts)
	}
	if(!key_get(&key)){
		return 1;
	}
	const int s = socket(AF_INET, SOCK_STREAM, 0);
	if(s < 0 || bind(s, (struct sockaddr *)&a, sizeof(a)) != 0 || listen(s, PROVING_MAX) != 0){
		if(errno != EADDRINUSE){ // (it's on already)
			printf("REMOTE: can't wait for other machines: %s\n", strerror(errno));
		}
		return 1;
	}
	printf("REMOTE: waiting for our other machines, on port %u\n", PORT_FIRST + getuid());
	while(on_get()){
		struct pollfd p = { .fd = s, .events = POLLIN };
		pthread_mutex_lock(&lock);
		const bool full = (proving >= PROVING_MAX);
		pthread_mutex_unlock(&lock);
		if(full){
			usleep(TURN * 100);
		}else if(poll(&p, 1, TURN) > 0){
			const int fd = accept(s, NULL, NULL);
			if(fd >= 0){
				take_one(fd);
			}else{
				usleep(TURN * 100);
			}
		}
	}
	printf("REMOTE: off\n");
	return 0; // (which closes them all)
}
