//              ---- keys.c ----
// this source code (making up part of remote)
// is copyright 2026-2027 Scott Parlane
// SPDX-License-Identifier: GPL-3.0-only

// Our key, and the list of those that we accept. They're files that only their owner can use: if others could read the key
// they could be us, and if they could change the list they could be let in

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include <psa/crypto.h>

#include "remote.h"

#define FILE_MAX 16384

static const char *directory(void){
	const char *other = getenv("REMOTE_DIRECTORY"); // (for trying it)
	return (other != NULL) ? other : "/home/.remote";
}

static bool file_name(const char *name, char *to, size_t max){
	const int length = snprintf(to, max, "%s/%s", directory(), name);
	return length > 0 && (size_t)length < max;
}

static bool failed(const char *path){
	printf("remote: %s: %s\n", path, strerror(errno));
	return false;
}

// Is it ours, and only ours ?
static bool is_private(const char *path, const struct stat *s){
	if(s->st_uid == getuid() && (s->st_mode & 077) == 0){
		return true;
	}
	printf("remote: others can use %s, so it isn't safe. (It has to be on an ext2 disk, and be yours, with mode %s)\n", path,
		S_ISDIR(s->st_mode) ? "0700" : "0600");
	return false;
}

static bool get_directory(void){
	struct stat s;
	const char *path = directory();
	if(mkdir(path, 0700) != 0 && errno != EEXIST){
		return failed(path);
	}
	if(stat(path, &s) != 0){
		return failed(path);
	}
	return is_private(path, &s);
}

// Read all of one, with a 0 after it (even if there isn't one). Returns its length, 0: there isn't one, or -1
static int read_private(const char *name, char *to, size_t max){
	char path[200];
	struct stat s;
	to[0] = '\0';
	if(!get_directory() || !file_name(name, path, sizeof(path))){
		return -1;
	}
	const int fd = open(path, O_RDONLY);
	if(fd < 0){
		return (errno == ENOENT) ? 0 : (failed(path), -1);
	}
	size_t length = 0;
	ssize_t got = 1;
	const bool ok = fstat(fd, &s) == 0 && is_private(path, &s);
	while(ok && got > 0 && length < max - 1){
		got = read(fd, to + length, max - 1 - length);
		length += (got > 0) ? got : 0;
	}
	close(fd);
	if(ok && (got < 0 || length == max - 1)){
		printf("remote: couldn't read %s\n", path);
	}
	to[length] = '\0';
	return (ok && got == 0) ? (int)length : -1;
}

// Write a new one, and then put it in place of any old one. (So it's always one or the other)
static bool write_private(const char *name, const char *data, size_t length){
	char path[200], new[200];
	struct stat s;
	if(!get_directory() || !file_name(name, path, sizeof(path)) || !file_name("new", new, sizeof(new))){
		return false;
	}
	if(unlink(new) != 0 && errno != ENOENT){
		return failed(new);
	}
	const int fd = open(new, O_WRONLY | O_CREAT | O_EXCL, 0600);
	if(fd < 0){
		return failed(new);
	}
	// (nothing's written until we know that it's private)
	const bool private = fstat(fd, &s) == 0 && is_private(new, &s);
	const bool ok = private && write(fd, data, length) == (ssize_t)length && fsync(fd) == 0;
	if(close(fd) != 0 || !ok || rename(new, path) != 0){
		if(private){
			failed(path);
		}
		unlink(new);
		return false;
	}
	return true;
}

static bool crypto(const char *what, int status){
	if(status != 0){
		printf("remote: %s failed (-0x%x)\n", what, (unsigned)-status);
	}
	return status == 0;
}

bool key_id(const mbedtls_pk_context *pk, uint8_t id[ID_SIZE]){
	uint8_t data[200];
	size_t length;
	const int size = mbedtls_pk_write_pubkey_der(pk, data, sizeof(data)); // (it's at the end)
	return size > 0 && psa_hash_compute(PSA_ALG_SHA_256, data + sizeof(data) - size, size, id, ID_SIZE, &length) == PSA_SUCCESS
		&& length == ID_SIZE;
}

static bool make_key(mbedtls_pk_context *pk){
	static uint8_t text[1024];
	psa_key_attributes_t about = PSA_KEY_ATTRIBUTES_INIT;
	psa_key_id_t made = 0;
	psa_set_key_type(&about, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1));
	psa_set_key_bits(&about, 256);
	psa_set_key_algorithm(&about, PSA_ALG_ECDSA(PSA_ALG_ANY_HASH));
	psa_set_key_usage_flags(&about, PSA_KEY_USAGE_SIGN_HASH | PSA_KEY_USAGE_SIGN_MESSAGE | PSA_KEY_USAGE_EXPORT);
	bool ok = crypto("making a key", psa_generate_key(&about, &made)) && crypto("making a key", mbedtls_pk_copy_from_psa(made, pk))
		&& crypto("making a key", mbedtls_pk_write_key_pem(pk, text, sizeof(text)))
		&& write_private("key", (const char *)text, strlen((const char *)text));
	psa_destroy_key(made);
	mbedtls_platform_zeroize(text, sizeof(text));
	return ok;
}

// Say what our key is, signed with it
static bool make_certificate(our_key *key){
	static const char name[] = "CN=remote";
	static uint8_t data[1024];
	const uint8_t serial = 1;
	mbedtls_x509write_cert w;
	mbedtls_x509write_crt_init(&w);
	mbedtls_x509write_crt_set_version(&w, MBEDTLS_X509_CRT_VERSION_3);
	mbedtls_x509write_crt_set_md_alg(&w, MBEDTLS_MD_SHA256);
	mbedtls_x509write_crt_set_subject_key(&w, &key->pk);
	mbedtls_x509write_crt_set_issuer_key(&w, &key->pk);
	bool ok = mbedtls_x509write_crt_set_serial_raw(&w, &serial, 1) == 0
		&& mbedtls_x509write_crt_set_validity(&w, "19700101000000", "99991231235959") == 0
		&& mbedtls_x509write_crt_set_subject_name(&w, name) == 0 && mbedtls_x509write_crt_set_issuer_name(&w, name) == 0;
	const int size = ok ? mbedtls_x509write_crt_der(&w, data, sizeof(data)) : -1; // (at the end too)
	ok = size > 0 && mbedtls_x509_crt_parse_der(&key->certificate, data + sizeof(data) - size, size) == 0;
	mbedtls_x509write_crt_free(&w);
	if(!ok){
		printf("remote: couldn't make a certificate (-0x%x)\n", (unsigned)-size);
	}
	return ok;
}

// A processor without random numbers of its own (rdrand) has them made from when devices interrupt, which can take a while
#define RANDOM_WAIT 120 // (seconds)
static bool start_crypto(void){
	for(int waited = 0; psa_crypto_init() != PSA_SUCCESS; waited++){
		if(waited == RANDOM_WAIT){
			printf("remote: there still aren't enough random numbers to make keys with\n");
			return false;
		}
		if(waited == 0){
			printf("remote: waiting for enough random numbers. (Typing, the network and disks all help)\n");
			fflush(stdout);
		}
		sleep(1);
	}
	return true;
}

bool key_get(our_key *key){
	static char text[FILE_MAX];
	mbedtls_pk_init(&key->pk);
	mbedtls_x509_crt_init(&key->certificate);
	if(!start_crypto()){
		return false;
	}
	const int length = read_private("key", text, sizeof(text));
	bool ok = length >= 0;
	if(length > 0){
		ok = crypto("reading the key", mbedtls_pk_parse_key(&key->pk, (const uint8_t *)text, length + 1, NULL, 0));
	}else if(ok){
		ok = make_key(&key->pk);
	}
	mbedtls_platform_zeroize(text, sizeof(text));
	if(ok && key_id(&key->pk, key->id) && make_certificate(key)){
		return true;
	}
	key_free(key);
	return false;
}

void key_free(our_key *key){
	mbedtls_pk_free(&key->pk);
	mbedtls_x509_crt_free(&key->certificate);
}

// ---- the others ----

bool known_name_ok(const char *name){
	const size_t length = strlen(name);
	return length > 0 && length < NAME_MAX_REMOTE && strspn(name, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_.") == length;
}

static bool read_id(const char *text, uint8_t id[ID_SIZE]){
	if(strlen(text) != ID_SIZE * 2 || strspn(text, "0123456789abcdef") != ID_SIZE * 2){
		return false;
	}
	for(size_t i = 0; i < ID_SIZE; i++){
		const char byte[3] = { text[i * 2], text[i * 2 + 1], '\0' };
		id[i] = strtoul(byte, NULL, 16);
	}
	return true;
}

// Each line is a name, its address, its port, and its key's id
static bool read_known(known_list *known, char *text){
	unsigned number = 0;
	for(char *line = text, *next; *line != '\0'; line = next){
		next = line + strcspn(line, "\n");
		next += (*next != '\0') ? (*next = '\0', 1) : 0;
		number++;
		machine m;
		char id[ID_SIZE * 2 + 2], more;
		if(known->count == KNOWN_MAX || sscanf(line, "%31s %15s %u %65s %c", m.name, m.address, &m.port, id, &more) != 4
		   || !known_name_ok(m.name) || m.port == 0 || m.port > 65535 || !read_id(id, m.id)){
			printf("remote: line %u of %s/known is wrong\n", number, directory());
			return false; // (guessing what it was meant to say wouldn't be safe)
		}
		known->machines[known->count++] = m;
	}
	return true;
}

bool known_get(known_list *known){
	char *text = malloc(FILE_MAX); // (more than one thread can be doing this)
	known->count = 0;
	const bool ok = text != NULL && read_private("known", text, FILE_MAX) >= 0 && read_known(known, text);
	free(text);
	return ok;
}

// Is it remembered that we wait for the others ?
bool on_get(void){
	char nothing[8];
	return read_private("on", nothing, sizeof(nothing)) > 0;
}

bool on_put(bool on){
	char path[200];
	if(on){
		return write_private("on", "\n", 1);
	}
	return file_name("on", path, sizeof(path)) && (unlink(path) == 0 || errno == ENOENT || failed(path));
}

bool known_put(const known_list *known){
	static char text[FILE_MAX];
	size_t length = 0;
	for(size_t i = 0; i < known->count; i++){
		const machine *m = &known->machines[i];
		length += snprintf(text + length, sizeof(text) - length, "%s %s %u ", m->name, m->address, m->port);
		for(size_t j = 0; j < ID_SIZE; j++){
			length += snprintf(text + length, sizeof(text) - length, "%02x", m->id[j]);
		}
		length += snprintf(text + length, sizeof(text) - length, "\n");
	}
	return write_private("known", text, length);
}

const machine *known_find(const known_list *known, const uint8_t id[ID_SIZE]){
	for(size_t i = 0; i < known->count; i++){
		if(memcmp(known->machines[i].id, id, ID_SIZE) == 0){
			return &known->machines[i];
		}
	}
	return NULL;
}

const machine *known_named(const known_list *known, const char *name){
	for(size_t i = 0; i < known->count; i++){
		if(strcmp(known->machines[i].name, name) == 0){
			return &known->machines[i];
		}
	}
	return NULL;
}

bool known_add(known_list *known, const machine *m){
	size_t left = 0;
	for(size_t i = 0; i < known->count; i++){
		const machine *old = &known->machines[i];
		if(strcmp(old->name, m->name) != 0 && memcmp(old->id, m->id, ID_SIZE) != 0){
			known->machines[left++] = *old;
		}
	}
	known->count = left;
	if(left == KNOWN_MAX){
		return false;
	}
	known->machines[known->count++] = *m;
	return true;
}
