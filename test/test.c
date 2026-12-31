//              ---- test.c ----
// this source code (making up part of the test of remote)
// is copyright 2026 Scott Parlane
// SPDX-License-Identifier: GPL-3.0-only

// Attack it, on Linux (see go.sh). Each end is a process, with its own directory for its key

#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>

#include <psa/crypto.h>

#include "../remote.h"

#define LOTS 3000000

static int tests = 0, wrong = 0;
static const char *work;

static void result(const char *what, bool ok){
	tests++;
	if(!ok){
		wrong++;
		printf("WRONG: %s\n", what);
	}
}

static void be(const char *who){
	char path[200];
	snprintf(path, sizeof(path), "%s/%s", work, who);
	setenv("REMOTE_DIRECTORY", path, 1);
}

static bool id_of(const char *who, uint8_t id[ID_SIZE]){
	our_key key;
	be(who);
	if(!key_get(&key)){
		return false;
	}
	memcpy(id, key.id, ID_SIZE);
	key_free(&key);
	return true;
}

static known_list only(const char *who){
	known_list k = { .count = 1 };
	strcpy(k.machines[0].name, who);
	strcpy(k.machines[0].address, "10.0.0.1");
	k.machines[0].port = 5901;
	if(!id_of(who, k.machines[0].id)){
		exit(9);
	}
	return k;
}

// What an end does with a socket. It returns its exit status, and 0 is that it worked
typedef int (*side)(int fd, const void *data);

static pid_t start(side s, int fd, int other, const void *data){
	const pid_t pid = fork();
	if(pid == 0){
		if(other >= 0){
			close(other);
		}
		_exit(s(fd, data));
	}
	return pid;
}

static int end_of(pid_t pid){
	int status;
	waitpid(pid, &status, 0);
	return WIFEXITED(status) ? WEXITSTATUS(status) : 100 + WTERMSIG(status);
}

// ---- an end that's as it should be ----

typedef struct {
	const char *who;
	const known_list *known;
	const uint8_t *wanted;
	bool server;
	int out; // (pairing) where to say what the number is
} end_data;

static void fill_data(uint8_t *data, size_t size, bool server){
	for(size_t i = 0; i < size; i++){
		data[i] = i * 7 + i / 251 + server;
	}
}

static void *write_lots(void *data){
	const end_data *d = ((void **)data)[1];
	uint8_t *all = malloc(LOTS);
	fill_data(all, LOTS, d->server);
	bool ok = true;
	for(size_t at = 0, some = 1; ok && at < LOTS; at += some){ // (in different sizes)
		some = (some * 3 + 1) % 40000;
		some = (some < LOTS - at) ? some : LOTS - at;
		ok = link_write(((void **)data)[0], all + at, some);
	}
	free(all);
	return ok ? data : NULL;
}

// 1: it wasn't let in. 2: it was, but it didn't work after that. 3: what came was wrong
static int talk(int fd, const void *data){
	static connection l;
	const end_data *d = data;
	our_key key;
	be(d->who);
	if(!key_get(&key) || !link_start(&l, fd, d->server, &key, d->known, d->wanted)){
		return 1;
	}
	// (someone in between can always make it wait)
	l.until = link_now() + 8;
	uint8_t *got = malloc(LOTS), *right = malloc(LOTS);
	void *arg[2] = { &l, (void *)d }, *wrote = NULL;
	pthread_t thread;
	pthread_create(&thread, NULL, write_lots, arg);
	fill_data(right, LOTS, !d->server);
	size_t have = 0;
	while(have < LOTS){
		const int more = link_read_some(&l, got + have, LOTS - have);
		if(more <= 0){
			break;
		}
		if(memcmp(got + have, right + have, more) != 0){
			return 3;
		}
		have += more;
	}
	if(have < LOTS){
		return 2;
	}
	pthread_join(thread, &wrote);
	return (wrote != NULL) ? 0 : 2;
}

static void two(side a, const void *a_data, side b, const void *b_data, int ends[2]){
	int s[2];
	socketpair(AF_UNIX, SOCK_STREAM, 0, s);
	const pid_t first = start(a, s[0], s[1], a_data), second = start(b, s[1], s[0], b_data);
	close(s[0]);
	close(s[1]);
	ends[0] = end_of(first);
	ends[1] = end_of(second);
}

static void check_keys(void){
	known_list a = only("a"), b = only("b"), none = { .count = 0 };
	int ends[2];
	uint8_t c[ID_SIZE];
	id_of("c", c);
	end_data server = { .who = "a", .known = &b, .server = true }, client = { .who = "b", .known = &a, .wanted = a.machines[0].id };
	two(talk, &server, talk, &client, ends);
	result("they know each other", ends[0] == 0 && ends[1] == 0);
	client.who = "c";
	two(talk, &server, talk, &client, ends);
	result("the server doesn't know the client", ends[0] == 1 && ends[1] != 0 && ends[1] != 3);
	client.who = "b";
	server.known = &none;
	two(talk, &server, talk, &client, ends);
	result("the server knows nobody", ends[0] == 1 && ends[1] != 0);
	server.known = &b;
	client.known = &b;
	two(talk, &server, talk, &client, ends);
	result("the client doesn't know the server", ends[0] != 0 && ends[1] == 1);
	client.known = &a;
	client.wanted = c;
	two(talk, &server, talk, &client, ends);
	result("it's another that the client knows", ends[0] != 0 && ends[1] == 1);
	known_list ours = only("a");
	server.known = client.known = &ours;
	client.who = "a";
	client.wanted = NULL;
	two(talk, &server, talk, &client, ends);
	result("it's our own key", ends[0] == 1 && ends[1] == 1);
}

// ---- clients that aren't ours ----

typedef struct {
	bool certificate;
	mbedtls_ssl_protocol_version version;
} odd_data;

static int odd_send(void *data, const unsigned char *from, size_t size){
	const ssize_t sent = send(*(int *)data, from, size, MSG_NOSIGNAL);
	return (sent > 0) ? (int)sent : MBEDTLS_ERR_SSL_INTERNAL_ERROR;
}

static int odd_receive(void *data, unsigned char *to, size_t max){
	const ssize_t got = recv(*(int *)data, to, max, 0);
	return (got >= 0) ? (int)got : MBEDTLS_ERR_SSL_INTERNAL_ERROR;
}

// 0: it got something from the server
static int odd_client(int fd, const void *data){
	const odd_data *d = data;
	our_key key;
	mbedtls_ssl_config c;
	mbedtls_ssl_context ssl;
	uint8_t byte;
	be("b"); // (even with a key that's known)
	if(!key_get(&key)){
		return 9;
	}
	mbedtls_ssl_config_init(&c);
	mbedtls_ssl_init(&ssl);
	mbedtls_ssl_config_defaults(&c, MBEDTLS_SSL_IS_CLIENT, MBEDTLS_SSL_TRANSPORT_STREAM, MBEDTLS_SSL_PRESET_DEFAULT);
	mbedtls_ssl_conf_authmode(&c, MBEDTLS_SSL_VERIFY_NONE);
	mbedtls_ssl_conf_min_tls_version(&c, d->version);
	mbedtls_ssl_conf_max_tls_version(&c, d->version);
	if(d->certificate){
		mbedtls_ssl_conf_own_cert(&c, &key.certificate, &key.pk);
	}
	mbedtls_ssl_setup(&ssl, &c);
	mbedtls_ssl_set_hostname(&ssl, NULL);
	mbedtls_ssl_set_bio(&ssl, &fd, odd_send, odd_receive, NULL);
	const int status = mbedtls_ssl_handshake(&ssl);
	return (status == 0 && mbedtls_ssl_read(&ssl, &byte, 1) == 1) ? 0 : 1;
}

static int noise(int fd, const void *data){
	uint8_t bytes[5000];
	srand(*(const int *)data);
	const size_t size = rand() % sizeof(bytes);
	for(size_t i = 0; i < size; i++){
		bytes[i] = rand();
	}
	if(rand() % 2 == 0 && size > 5){ // (so that it looks like one of TLS's)
		memcpy(bytes, "\x16\x03\x01", 3);
		bytes[3] = size >> 8;
		bytes[4] = size - 5;
	}
	return (write(fd, bytes, size) >= 0) ? 0 : 1;
}

static int silence(int fd, const void *data){
	(void)fd;
	(void)data;
	sleep(HANDSHAKE_TIME + 3);
	return 0;
}

static void check_odd(void){
	known_list b = only("b");
	const end_data server = { .who = "a", .known = &b, .server = true };
	int ends[2];
	const odd_data right = { true, MBEDTLS_SSL_VERSION_TLS1_3 }, bare = { false, MBEDTLS_SSL_VERSION_TLS1_3 }, old = { true, MBEDTLS_SSL_VERSION_TLS1_2 };
	two(talk, &server, odd_client, &right, ends);
	result("(this can connect, if it's as it should be)", ends[1] == 0);
	two(talk, &server, odd_client, &bare, ends);
	result("the client has no certificate", ends[0] == 1 && ends[1] == 1);
	two(talk, &server, odd_client, &old, ends);
	result("the client only has TLS 1.2", ends[0] == 1 && ends[1] == 1);
	bool ok = true;
	for(int seed = 0; seed < 40; seed++){
		two(talk, &server, noise, &seed, ends);
		ok = ok && ends[0] == 1;
	}
	result("noise", ok);
	const time_t before = time(NULL);
	two(talk, &server, silence, NULL, ends);
	result("someone who says nothing", ends[0] == 1 && time(NULL) - before < HANDSHAKE_TIME + 5);
}

// ---- someone in between, who changes what's sent ----

// Pass it all on, but for one byte. change is which (they're counted both ways together), or it's all said twice from there
static int between(const int from[2], long change, bool twice){
	long count = 0;
	while(1){
		fd_set set;
		FD_ZERO(&set);
		FD_SET(from[0], &set);
		FD_SET(from[1], &set);
		select(((from[0] > from[1]) ? from[0] : from[1]) + 1, &set, NULL, NULL, NULL);
		for(int i = 0; i < 2; i++){
			uint8_t some[2048];
			if(!FD_ISSET(from[i], &set)){
				continue;
			}
			const ssize_t got = read(from[i], some, sizeof(some));
			if(got <= 0){
				return 0;
			}
			const bool here = change >= count && change < count + got;
			if(here && !twice){
				some[change - count] ^= 1 << change % 8;
			}
			count += got;
			for(int n = (here && twice) ? 0 : 1; n < 2; n++){
				if(send(from[!i], some, got, MSG_NOSIGNAL) != got){
					return 0;
				}
			}
		}
	}
}

static void check_changes(int seed){
	known_list a = only("a"), b = only("b");
	const end_data server = { .who = "a", .known = &b, .server = true }, client = { .who = "b", .known = &a, .wanted = a.machines[0].id };
	int believed = 0, finished = 0;
	srand(seed);
	for(int i = 0; i < 40; i++){
		int s[2], c[2];
		// (mostly in the handshake, which is about 2500 bytes)
		const long change = (i == 0) ? -1 : (i % 3 != 0) ? rand() % 2500 : rand() % LOTS;
		socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, s);
		socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, c);
		const pid_t middle = fork();
		if(middle == 0){
			close(s[0]);
			close(c[0]);
			_exit(between((int[2]){ s[1], c[1] }, change, i % 5 == 1));
		}
		close(s[1]);
		close(c[1]);
		const pid_t one = start(talk, s[0], c[0], &server), other = start(talk, c[0], s[0], &client);
		close(s[0]);
		close(c[0]);
		const int first = end_of(one), second = end_of(other);
		end_of(middle);
		believed += (first == 3 || second == 3 || first >= 100 || second >= 100);
		finished += (first == 0 && second == 0);
		if(i == 0){
			result("(it passes everything on)", finished == 1);
			finished = 0;
		}
	}
	result("nobody believed what was changed", believed == 0);
	result("and nothing that was changed worked", finished == 0);
}

// ---- pairing ----

static void too_long(int signal_number){
	(void)signal_number;
	printf("WRONG: it never ended\n");
	_exit(1);
}

static int pair_end(int fd, const void *data){
	static connection l;
	const end_data *d = data;
	our_key key;
	unsigned said[2] = { NUMBERS, 5900 + d->server };
	be(d->who);
	if(!key_get(&key) || !link_start(&l, fd, d->server, &key, NULL, NULL) || !pair_number(&l, d->server, &said[0])){
		return 1;
	}
	// (known is only for this: does its user say no ?)
	const bool agreed = pair_agree(&l, d->known == NULL, &said[1]);
	if(write(d->out, said, sizeof(said)) != sizeof(said)){
		return 9;
	}
	return agreed ? 0 : 2;
}

// Someone in between is a server for one, and a client for the other
typedef struct {
	int other;
	int out;
} thief_data;

static int thief(int fd, const void *data){
	const thief_data *t = data;
	const pid_t pid = fork();
	const end_data d = { .who = (pid == 0) ? "c" : "d", .server = (pid == 0), .out = t->out };
	const int got = pair_end((pid == 0) ? fd : t->other, &d);
	return (pid == 0) ? got : end_of(pid);
}

// One that says something else than what it promised
static int liar(int fd, const void *data){
	static connection l;
	uint8_t bytes[32] = { 1 }, theirs[32];
	our_key key;
	(void)data;
	be("c");
	if(!key_get(&key) || !link_start(&l, fd, true, &key, NULL, NULL)){
		return 1;
	}
	link_write(&l, bytes, 32);
	link_read(&l, theirs, 32);
	link_write(&l, bytes, 32);
	return link_read(&l, theirs, 3) ? 0 : 1; // (did it agree ?)
}

static void check_pairing(void){
	known_list no = { .count = 0 };
	unsigned a[2] = { 0 }, b[2] = { 0 };
	int ends[2], out[2], other[2];
	pipe(out);
	pipe(other);
	end_data server = { .who = "a", .server = true, .out = out[1] }, client = { .who = "b", .out = other[1] };
	unsigned last = NUMBERS;
	bool ok = true, changes = false;
	for(int i = 0; i < 5; i++){
		two(pair_end, &server, pair_end, &client, ends);
		ok = ok && read(out[0], a, sizeof(a)) == sizeof(a) && read(other[0], b, sizeof(b)) == sizeof(b)
			&& ends[0] == 0 && ends[1] == 0 && a[0] == b[0] && a[0] < NUMBERS && a[1] == 5900 && b[1] == 5901;
		changes = changes || (i > 0 && a[0] != last);
		last = a[0];
	}
	result("both have the same number", ok && changes);
	client.known = &no;
	two(pair_end, &server, pair_end, &client, ends);
	result("one of them says no", ends[0] == 2 && ends[1] == 2);
	read(out[0], a, sizeof(a));
	read(other[0], b, sizeof(b));
	client.known = NULL;
	two(liar, NULL, pair_end, &client, ends);
	result("it isn't what was promised", ends[0] == 1 && ends[1] == 1);
	int same = 0;
	for(int i = 0; i < 30; i++){
		int s[2], c[2], thiefs[2];
		socketpair(AF_UNIX, SOCK_STREAM, 0, s);
		socketpair(AF_UNIX, SOCK_STREAM, 0, c);
		pipe(thiefs);
		const thief_data t = { .other = s[1], .out = thiefs[1] };
		const pid_t one = start(pair_end, s[0], s[1], &server), two_ = start(pair_end, c[0], c[1], &client), middle = start(thief, c[1], -1, &t);
		close(s[0]);
		close(s[1]);
		close(c[0]);
		close(c[1]);
		const int first = end_of(one), second = end_of(two_), third = end_of(middle);
		if(first != 0 || second != 0 || third != 0 || read(out[0], a, sizeof(a)) != sizeof(a) || read(other[0], b, sizeof(b)) != sizeof(b)){
			same = 100;
			break;
		}
		same += (a[0] == b[0]);
		close(thiefs[0]);
		close(thiefs[1]);
	}
	result("the numbers are different if someone's in between", same == 0);
}

// ---- files ----

static void put(const char *name, const char *text, mode_t mode){
	char path[200];
	snprintf(path, sizeof(path), "%s/files/%s", work, name);
	unlink(path);
	const int fd = open(path, O_WRONLY | O_CREAT, 0600);
	if(fd < 0 || write(fd, text, strlen(text)) < 0 || fchmod(fd, mode) != 0){
		printf("couldn't make %s\n", path);
	}
	close(fd);
}

static bool same_key(const uint8_t id[ID_SIZE]){
	our_key key;
	if(!key_get(&key)){
		return false;
	}
	const bool same = memcmp(key.id, id, ID_SIZE) == 0;
	key_free(&key);
	return same;
}

static void check_files(void){
	char path[200], id[65];
	uint8_t first[ID_SIZE];
	known_list k;
	our_key key;
	struct stat s;
	result("a new key", id_of("files", first) && same_key(first));
	snprintf(path, sizeof(path), "%s/files/key", work);
	result("it's private", stat(path, &s) == 0 && (s.st_mode & 07777) == 0600);
	chmod(path, 0640);
	result("others can read it", !key_get(&key));
	chmod(path, 0600);
	result("and then they can't", same_key(first));
	snprintf(path, sizeof(path), "%s/files", work);
	chmod(path, 0770);
	result("others can write to the directory", !key_get(&key));
	chmod(path, 0700);
	put("key", "-----BEGIN nothing-----\n", 0600);
	result("it isn't a key", !key_get(&key));

	memset(id, 'a', 64);
	id[64] = '\0';
	char line[300];
	result("no list", known_get(&k) && k.count == 0);
	snprintf(line, sizeof(line), "desk 10.0.0.2 5901 %s\nlaptop 10.0.0.3 5902 b%s\n", id, id + 1);
	put("known", line, 0600);
	result("two that are known", known_get(&k) && k.count == 2 && known_named(&k, "laptop") == &k.machines[1] && k.machines[1].id[0] == 0xBA);
	machine m = k.machines[1];
	strcpy(m.address, "10.0.0.9");
	result("change one", known_add(&k, &m) && k.count == 2 && known_put(&k) && known_get(&k) && strcmp(known_find(&k, m.id)->address, "10.0.0.9") == 0);
	strcpy(m.name, "desk");
	result("one takes the other's name", known_add(&k, &m) && k.count == 1);
	for(size_t i = 0; i < KNOWN_MAX + 1; i++){
		snprintf(m.name, sizeof(m.name), "m%u", (unsigned)i);
		m.id[0] = i;
		m.id[1] = 1;
		result("add more", known_add(&k, &m) == (i < KNOWN_MAX - 1));
	}
	put("known", line, 0644);
	result("others can read the list", !known_get(&k));
	static const char *const bad[] = { "desk 10.0.0.2 5901\n", "desk 10.0.0.2 5901 aa\n", "desk 10.0.0.2 0 %s\n", "desk 10.0.0.2 70000 %s\n", "desk 10.0.0.2 5901 %sa\n",
		"de/sk 10.0.0.2 5901 %s\n", "desk 10.0.0.2 5901 %s more\n", "\n", "nodesknodesknodesknodesknodesknodesk 10.0.0.2 5901 %s\n" };
	for(size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++){
#pragma GCC diagnostic ignored "-Wformat-nonliteral"
		snprintf(line, sizeof(line), bad[i], id);
		put("known", line, 0600);
		result(bad[i], !known_get(&k));
	}
	result("names", known_name_ok("desk-1") && !known_name_ok("") && !known_name_ok("a b") && !known_name_ok("a\nb"));
}

int main(int argc, char **argv){
	if(argc != 3){
		return 1;
	}
	work = argv[1];
	signal(SIGPIPE, SIG_IGN);
	signal(SIGALRM, too_long);
	setvbuf(stdout, NULL, _IONBF, 0);
	// (what it says is wrong is on purpose, so go.sh doesn't show that unless something is)
	pid_t pids[5];
	void (*const all[4])(void) = { check_keys, check_odd, check_pairing, check_files };
	uint8_t id[ID_SIZE];
	if(!id_of("a", id) || !id_of("b", id) || !id_of("c", id) || !id_of("d", id)){
		return 1;
	}
	for(int i = 0; i < 5; i++){
		pids[i] = fork();
		if(pids[i] == 0){
			alarm(100);
			if(i < 4){
				all[i]();
			}else{
				check_changes(atoi(argv[2]));
			}
			printf("part %d: %d tests, %d wrong\n", i + 1, tests, wrong);
			_exit(wrong != 0);
		}
	}
	int bad = 0;
	for(int i = 0; i < 5; i++){
		bad += (end_of(pids[i]) != 0);
	}
	printf("%s\n", (bad == 0) ? "PASS" : "FAIL");
	return bad != 0;
}
