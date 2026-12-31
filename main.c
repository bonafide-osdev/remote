//              ---- main.c ----
// this source code (making up part of remote)
// is copyright 2026 Scott Parlane
// SPDX-License-Identifier: GPL-3.0-only

// The commands. This is always a program of whoever uses it, and can't do anything that they couldn't

#include <errno.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>

#include <auth/auth.h>
#include <extra/file_hooks.h>
#include <loader/start.h>
#include <vfs/file.h>

#include "remote.h"

#define PAIR_TIME 180 // seconds

static int usage(void){
	printf("remote: use the windows of one of your machines on another, encrypted\n"
		"  remote pair NAME           let another machine and this one know each other: it waits for the other, which does\n"
		"  remote pair NAME ADDRESS   this one. (NAME is what to call the other one, here)\n"
		"  remote on                  let those machines use this one's windows, from now on\n"
		"  remote off                 don't\n"
		"  remote show NAME [ADDRESS] use that machine's windows here, until ctrl-C\n"
		"  remote list                which machines are known\n"
		"  remote forget NAME         don't know that one any more\n");
	return 1;
}

// Another of the two, or -1
static int wait_for_one(void){
	struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(PORT_PAIR) };
	struct pollfd p = { .fd = socket(AF_INET, SOCK_STREAM, 0), .events = POLLIN };
	if(p.fd < 0 || bind(p.fd, (struct sockaddr *)&a, sizeof(a)) != 0 || listen(p.fd, 1) != 0){
		printf("remote: can't wait for it: %s\n", strerror(errno));
		return -1;
	}
	return p.fd;
}

static bool ask_yes(void){
	char answer[16];
	printf("Is it the same number there ? If it isn't, someone's in between. (yes or no) ");
	fflush(stdout);
	return fgets(answer, sizeof(answer), stdin) != NULL && (strcmp(answer, "yes\n") == 0 || strcmp(answer, "yes") == 0);
}

static int pair(const char *name, const char *address){
	static our_key key;
	static known_list known;
	static connection l;
	struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(PORT_PAIR) };
	socklen_t length = sizeof(a);
	const bool server = (address == NULL);
	if(!known_name_ok(name)){
		printf("remote: a name can only have letters, digits, and - _ . in it\n");
		return 1;
	}
	if(!server && inet_pton(AF_INET, address, &a.sin_addr) != 1){
		printf("remote: %s isn't an address\n", address);
		return 1;
	}
	if(!key_get(&key) || !known_get(&known)){
		return 1;
	}
	bool joined = false;
	if(server){
		const time_t until = link_now() + PAIR_TIME;
		const int s = wait_for_one();
		if(s < 0){
			return 1;
		}
		printf("Waiting for the other one. There, use: remote pair NAME ADDRESS (this one's)\n");
		fflush(stdout);
		while(!joined && link_now() < until){
			struct pollfd p = { .fd = s, .events = POLLIN };
			const int fd = (poll(&p, 1, 1000) > 0) ? accept(s, (struct sockaddr *)&a, &length) : -1;
			joined = fd >= 0 && link_start(&l, fd, true, &key, NULL, NULL);
		}
		close(s);
	}else{
		const int fd = socket(AF_INET, SOCK_STREAM, 0);
		if(fd < 0 || connect(fd, (struct sockaddr *)&a, sizeof(a)) != 0){
			printf("remote: can't connect to it: %s\n", strerror(errno));
			return 1;
		}
		joined = link_start(&l, fd, false, &key, NULL, NULL);
	}
	machine m = { .port = 0 };
	unsigned number, port = PORT_FIRST + getuid();
	l.until = link_now() + HANDSHAKE_TIME;
	if(!joined || !pair_number(&l, server, &number)){
		printf("remote: that didn't work\n");
		return 1;
	}
	printf("\n    %03u %03u\n\n", number / 1000, number % 1000);
	const bool yes = ask_yes();
	l.until = link_now() + PAIR_TIME;
	if(yes){
		printf("Waiting for the other one to say yes too\n");
		fflush(stdout);
	}
	const bool agreed = pair_agree(&l, yes, &port);
	snprintf(m.name, sizeof(m.name), "%s", name);
	inet_ntop(AF_INET, &a.sin_addr, m.address, sizeof(m.address));
	m.port = port;
	memcpy(m.id, l.id, ID_SIZE);
	link_end(&l);
	if(!agreed){
		printf("remote: they don't know each other: %s\n", yes ? "the other one didn't say yes" : "you didn't say yes");
		return 1;
	}
	// (it could have been changed while we waited)
	if(!known_get(&known) || !known_add(&known, &m) || !known_put(&known)){
		printf("remote: couldn't keep its key\n");
		return 1;
	}
	printf("This machine knows '%s' now. (remote on lets it use this one's windows, and remote show %s shows its here)\n", name, name);
	return 0;
}

static int turn(bool on){
	static our_key key;
	static known_list known;
	if(!on){
		if(!on_put(false)){
			return 1;
		}
		printf("It's off: other machines can't use this one's windows\n");
		return 0;
	}
	if(!key_get(&key) || !known_get(&known) || !on_put(true)){
		return 1;
	}
	char name[] = "remote", what[] = "serve", *arguments[] = { name, what };
	if(!program_run_with(&(program_details){ .name = "remote", .count = 2, .arguments = arguments, .environment = environ, .files = "" }, NULL)){
		printf("remote: couldn't start it: %s\n", strerror(errno));
		on_put(false);
		return 1;
	}
	printf("It's on, and will be whenever you have windows here. %s\n", (known.count > 0) ? "(remote list says for which machines)"
		: "But no other machine is known yet: see remote pair");
	return 0;
}

static int list(void){
	static known_list known;
	if(!known_get(&known)){
		return 1;
	}
	for(size_t i = 0; i < known.count; i++){
		printf("%-20s %s port %u\n", known.machines[i].name, known.machines[i].address, known.machines[i].port);
	}
	printf("%u known, and it's %s\n", (unsigned)known.count, on_get() ? "on" : "off");
	return 0;
}

static int forget(const char *name){
	static known_list known;
	if(!known_get(&known)){
		return 1;
	}
	const machine *m = known_named(&known, name);
	if(m == NULL){
		printf("remote: there's no '%s'\n", name);
		return 1;
	}
	const size_t at = m - known.machines;
	memmove(&known.machines[at], &known.machines[at + 1], (known.count - at - 1) * sizeof(known.machines[0]));
	known.count--;
	if(!known_put(&known)){
		return 1;
	}
	printf("This machine doesn't know '%s' any more. (That one still knows this one, until it's told to forget it too)\n", name);
	return 0;
}

int main(int argc, char **argv){
	const char *what = (argc > 1) ? argv[1] : "";
	if(!auth_init_connect()){
		return 1;
	}
	vfs_files_for_libc();
	if(strcmp(what, "pair") == 0 && (argc == 3 || argc == 4)){
		return pair(argv[2], argv[3]); // (NULL is after the last)
	}
	if(strcmp(what, "show") == 0 && (argc == 3 || argc == 4)){
		return show(argv[2], argv[3]);
	}
	if(strcmp(what, "forget") == 0 && argc == 3){
		return forget(argv[2]);
	}
	if(argc != 2){
		return usage();
	}
	return (strcmp(what, "on") == 0) ? turn(true) : (strcmp(what, "off") == 0) ? turn(false) : (strcmp(what, "list") == 0) ? list()
		: (strcmp(what, "serve") == 0) ? serve() : usage();
}
