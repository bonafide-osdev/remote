//              ---- link.c ----
// this source code (making up part of remote)
// is copyright 2026 Scott Parlane
// SPDX-License-Identifier: GPL-3.0-only

// The connection: TLS 1.3, where each end has a certificate that it signed itself. Nobody else's word counts for anything: all that
// matters is which key they have, which TLS makes them prove.
//
// mbedTLS can't be used by two threads at once, even for different connections. So there's a lock for all of it, and nobody waits for
// the network while they have that: what's come, and what's to go, is in memory

#include <errno.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>

#include <mbedtls/ssl.h>

#include "remote.h"

// Wait until there's something to do. false: it's been too long
static bool wait_for(const connection *l, short events){
	while(1){
		struct pollfd p = { .fd = l->fd, .events = events };
		const time_t now = time(NULL);
		if(l->until != 0 && now >= l->until){
			return false;
		}
		const int got = poll(&p, 1, (l->until != 0) ? (int)(l->until - now) * 1000 : -1);
		if(got > 0){
			return true;
		}
		if(got < 0 && errno != EINTR){
			return false;
		}
	}
}

static pthread_mutex_t crypto = PTHREAD_MUTEX_INITIALIZER;

void crypto_lock(void){
	pthread_mutex_lock(&crypto);
}

void crypto_unlock(void){
	pthread_mutex_unlock(&crypto);
}

// (these two are what mbedTLS calls)
static int put_out(void *data, const unsigned char *from, size_t size){
	connection *l = data;
	const size_t room = LINK_OUT - l->out_size, some = (size < room) ? size : room;
	if(some == 0){
		return MBEDTLS_ERR_SSL_WANT_WRITE;
	}
	memcpy(l->out + l->out_size, from, some);
	l->out_size += some;
	return some;
}

static int take_in(void *data, unsigned char *to, size_t max){
	connection *l = data;
	const size_t left = l->in_size - l->in_at, some = (max < left) ? max : left;
	if(some == 0){
		return MBEDTLS_ERR_SSL_WANT_READ;
	}
	memcpy(to, l->in + l->in_at, some);
	l->in_at += some;
	return some;
}

// Send what's in out. reader: only what can go now, as a reader can't wait for that. (If both ends' readers did, nobody would be
// reading, and neither would ever go on.) What's left is sent with whatever's written next
static bool flush(connection *l, bool reader){
	bool ok = true;
	if(!reader){
		pthread_mutex_lock(&l->sending);
	}else if(pthread_mutex_trylock(&l->sending) != 0){
		return true; // (whoever has it sends this too)
	}
	while(ok){
		uint8_t some[4096];
		crypto_lock();
		const size_t size = (l->out_size < sizeof(some)) ? l->out_size : sizeof(some);
		memcpy(some, l->out, size);
		crypto_unlock();
		if(size == 0){
			break;
		}
		if(!reader && !wait_for(l, POLLOUT)){
			ok = false;
			break;
		}
		const ssize_t sent = send(l->fd, some, size, MSG_NOSIGNAL | MSG_DONTWAIT);
		if(sent <= 0){
			const bool full = (sent < 0 && (errno == EAGAIN || errno == EWOULDBLOCK));
			ok = full;
			if(full && !reader){
				continue;
			}
			break;
		}
		// (more could have been put after it, but nobody else takes any out)
		crypto_lock();
		l->out_size -= sent;
		memmove(l->out, l->out + sent, l->out_size);
		crypto_unlock();
	}
	pthread_mutex_unlock(&l->sending);
	return ok;
}

// Get some more. (Only one thread reads, and all of what was there has been used)
static bool fill(connection *l){
	uint8_t some[LINK_IN / 4];
	const ssize_t got = wait_for(l, POLLIN) ? recv(l->fd, some, sizeof(some), 0) : -1;
	if(got <= 0){
		return false;
	}
	crypto_lock();
	memcpy(l->in, some, got);
	l->in_at = 0;
	l->in_size = got;
	crypto_unlock();
	return true;
}

// After mbedTLS has said this, can it be asked again ?
static bool go_on(connection *l, int status, bool reader){
	if(status == MBEDTLS_ERR_SSL_WANT_READ){
		return flush(l, reader) && fill(l);
	}
	if(status == MBEDTLS_ERR_SSL_WANT_WRITE){
		return flush(l, false);
	}
	return status == MBEDTLS_ERR_SSL_RECEIVED_NEW_SESSION_TICKET;
}

// Is this who it should be ? It's called for each certificate, and theirs is at depth 0. Whatever TLS thought of it doesn't matter:
// flags is what's wrong with it, and it isn't accepted unless that's 0
static int check(void *data, mbedtls_x509_crt *certificate, int depth, uint32_t *flags){
	connection *l = data;
	if(depth != 0){
		return 0;
	}
	l->allowed = false;
	if(key_id(&certificate->pk, l->id) && memcmp(l->id, l->ours, ID_SIZE) != 0){ // (we aren't someone else)
		const bool known = (l->known == NULL || known_find(l->known, l->id) != NULL);
		l->allowed = known && (l->wanted == NULL || memcmp(l->id, l->wanted, ID_SIZE) == 0);
	}
	*flags = l->allowed ? 0 : MBEDTLS_X509_BADCERT_OTHER;
	return 0;
}

bool link_start(connection *l, int fd, bool server, our_key *key, const known_list *known, const uint8_t *wanted){
	memset(l, 0, sizeof(*l));
	l->fd = fd;
	l->known = known;
	l->wanted = wanted;
	l->ours = key->id;
	l->until = time(NULL) + HANDSHAKE_TIME;
	pthread_mutex_init(&l->sending, NULL);
	crypto_lock();
	mbedtls_ssl_config_init(&l->config);
	mbedtls_ssl_init(&l->ssl);
	int status = mbedtls_ssl_config_defaults(&l->config, server ? MBEDTLS_SSL_IS_SERVER : MBEDTLS_SSL_IS_CLIENT, MBEDTLS_SSL_TRANSPORT_STREAM,
		MBEDTLS_SSL_PRESET_DEFAULT);
	mbedtls_ssl_conf_min_tls_version(&l->config, MBEDTLS_SSL_VERSION_TLS1_3);
	mbedtls_ssl_conf_max_tls_version(&l->config, MBEDTLS_SSL_VERSION_TLS1_3);
	mbedtls_ssl_conf_tls13_key_exchange_modes(&l->config, MBEDTLS_SSL_TLS1_3_KEY_EXCHANGE_MODE_EPHEMERAL);
	mbedtls_ssl_conf_authmode(&l->config, MBEDTLS_SSL_VERIFY_REQUIRED);
	mbedtls_ssl_conf_ca_chain(&l->config, &key->certificate, NULL); // (it has to have one. check decides)
	mbedtls_ssl_conf_verify(&l->config, check, l);
#ifdef MBEDTLS_SSL_SESSION_TICKETS
	if(server){
		mbedtls_ssl_conf_new_session_tickets(&l->config, 0); // (everyone proves it each time)
	}
#endif
	if(status == 0){
		status = mbedtls_ssl_conf_own_cert(&l->config, &key->certificate, &key->pk);
	}
	if(status == 0){
		status = mbedtls_ssl_setup(&l->ssl, &l->config);
	}
	if(status == 0){
		status = mbedtls_ssl_set_hostname(&l->ssl, NULL); // (it's a key that we want, not a name)
	}
	mbedtls_ssl_set_bio(&l->ssl, l, put_out, take_in, NULL);
	crypto_unlock();
	while(status == 0 && !mbedtls_ssl_is_handshake_over(&l->ssl)){
		crypto_lock();
		status = mbedtls_ssl_handshake(&l->ssl);
		crypto_unlock();
		if(status != 0 && go_on(l, status, false)){
			status = 0;
		}
	}
	const bool sent = flush(l, false); // (if it failed, that's why)
	// (the rest can't be, but it's what everything depends on)
	if(status != 0 || !sent || !l->allowed || mbedtls_ssl_get_verify_result(&l->ssl) != 0 || mbedtls_ssl_get_peer_cert(&l->ssl) == NULL
	   || mbedtls_ssl_get_version_number(&l->ssl) != MBEDTLS_SSL_VERSION_TLS1_3){
		link_end(l);
		return false;
	}
	l->until = 0;
	return true;
}

void link_end(connection *l){
	l->until = time(NULL) + 1;
	crypto_lock();
	if(mbedtls_ssl_is_handshake_over(&l->ssl)){
		mbedtls_ssl_close_notify(&l->ssl);
	}
	crypto_unlock();
	flush(l, false);
	crypto_lock();
	mbedtls_ssl_free(&l->ssl);
	mbedtls_ssl_config_free(&l->config);
	crypto_unlock();
	pthread_mutex_destroy(&l->sending);
	close(l->fd);
	l->fd = -1;
}

int link_read_some(connection *l, void *to, size_t max){
	int got;
	do{
		crypto_lock();
		got = mbedtls_ssl_read(&l->ssl, to, max);
		crypto_unlock();
	}while(got < 0 && go_on(l, got, true));
	return got;
}

bool link_read(connection *l, void *to, size_t size){
	for(size_t done = 0; done < size; ){
		const int got = link_read_some(l, (uint8_t *)to + done, size - done);
		if(got <= 0){
			return false;
		}
		done += got;
	}
	return true;
}

bool link_write(connection *l, const void *from, size_t size){
	for(size_t done = 0; done < size; ){
		crypto_lock();
		const int sent = mbedtls_ssl_write(&l->ssl, (const uint8_t *)from + done, size - done);
		crypto_unlock();
		if(sent <= 0 && !go_on(l, sent, false)){
			return false;
		}
		done += (sent > 0) ? sent : 0;
	}
	return flush(l, false);
}

bool link_secret(connection *l, const char *name, uint8_t *to, size_t size){
	crypto_lock();
	const int status = mbedtls_ssl_export_keying_material(&l->ssl, to, size, name, strlen(name), NULL, 0, 0);
	crypto_unlock();
	return status == 0;
}
