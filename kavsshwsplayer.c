/*
///////////////////////////////////////////////////////
kavsshwsplayer - SSH via WebSocket proxy records player

Author: kuzinandrey@yandex.ru
URL: https://www.github.com/KuzinAndrey/kavsshwsproxy
License: MIT
///////////////////////////////////////////////////////
Dependency:
    libevent - Event notification library (with WebSocket support !!!)
    zlib - general compession library 1.2.11
///////////////////////////////////////////////////////
History:
    2024-05-11 - Initial version
    2024-05-17 - Add /skip for skip long delays
///////////////////////////////////////////////////////
*/

#define PROJECT_NAME "kavsshwsproxy"
#define PROJECT_SUBNAME "kavsshwsplayer"
#define PROJECT_VERSION "0.3"
#define PROJECT_DATE "2026-12-31"
#define PROJECT_GIT "https://github.com/KuzinAndrey"
#define REC_HEADER_SIGN "SSH_SESSION_RECORD"
#define RECORD_UUID_FORMAT "%s/%08lx-%04lx-%04lx-%04lx-%012lx.%s"
#define PLAYER_MAX_CHUNK (1024 * 32)

#include <event2/buffer.h>
#include <event2/bufferevent.h>
#include <event2/event.h>
#include <event2/http.h>
#include <event2/ws.h>
#include <evhttp.h>
#include <event2/bufferevent_ssl.h>
#include <event2/thread.h>

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <ctype.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <syslog.h>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <unistd.h>

#include <json-c/json.h>
#include <zlib.h>

#define OPENSSL_NO_DEPRECATED_3_0
#include <openssl/ssl.h>
#include <openssl/err.h>

#define DEBUG(...) { fprintf(stderr, __VA_ARGS__); fprintf(stderr,"\n"); }
//#define DEBUG(...) syslog(LOG_INFO | LOG_PID, __VA_ARGS__);

#define DIE_OPENSSL(name) { fprintf(stderr, \
	"ERROR: openssl function %s (%s:%d)\n", \
	name, __FILE__, __LINE__); \
	ERR_print_errors_fp(stderr); \
	exit(EXIT_FAILURE); }

// Libevent global objects
struct event_base *base;
struct event *sig_int;
struct event *sig_term;
struct evhttp *http_server;

// Options from cli
char *opt_server_bind = "0.0.0.0";
int opt_server_port = 6971;
int opt_use_ssl = 1;
int opt_foreground = 0;
char *opt_records_dir = "/tmp/records";
char *opt_records_suffix = "sshproxyrec.gz";
char *opt_cert_full_chain = "fullchain.pem";
char *opt_cert_primary = "prikey.pem";

struct proxy_player {
	// Record
	unsigned long uuid[5];
	char *encrypt_pass;

	char *user;
	char *server_ip;
	in_port_t port;
	int pty_cols;
	int pty_rows;

	struct timeval start_time;
	double d_start;
	double d_prev;

	int play_mode; // 0 - stop, 1 - play
	int skip_mode;

	int websocket_state; // 0 - new, 1 - ok, 2 - closed
	struct evws_connection *evws;
	char name[INET6_ADDRSTRLEN];
	FILE *hist;

	struct event *play_ev;
	int timer_pending;
	int info_sent;
	int eof;
	int has_entry;
	struct timeval cur_tv;
	char cur_tag[4];
	unsigned char *cur_data;
	size_t cur_len;
};

int terminate = 0;

static void player_free(struct proxy_player *self);
static void player_schedule_next(struct proxy_player *self);

// Call back for incoming websocket command
static void
websocket_msg_cb(struct evws_connection *evws, int type, const unsigned char *data,
	size_t len, void *arg)
{
	struct proxy_player *self = arg;
	const char *msg = (const char *)data;

	(void)type;
	DEBUG("WS: %.*s", (int)len, msg);

	if (len == 5 && memcmp(msg, "/stop", 5) == 0) {
		DEBUG("'%s' want to quit", self->name);
		evws_close(evws, WS_CR_NORMAL);
	} else if (len == 6 && memcmp(msg, "/pause", 6) == 0) {
		DEBUG("'%s' want to pause", self->name);
		self->play_mode = 0;
		if (self->timer_pending && self->play_ev) {
			evtimer_del(self->play_ev);
			self->timer_pending = 0;
		}
	} else if (len == 5 && memcmp(msg, "/play", 5) == 0) {
		DEBUG("'%s' want to play", self->name);
		if (!self->play_mode) {
			self->play_mode = 1;
			if (!self->timer_pending) {
				if (!self->info_sent && self->play_ev) {
					struct timeval zero = { 0, 0 };
					evtimer_add(self->play_ev, &zero);
					self->timer_pending = 1;
				} else {
					player_schedule_next(self);
				}
			}
		}
	} else if (len == 5 && memcmp(msg, "/skip", 5) == 0) {
		DEBUG("'%s' want to skip", self->name);
		if (self->timer_pending && self->play_ev && self->play_mode) {
			// Skip current delay and process the pending entry right now
			evtimer_del(self->play_ev);
			self->timer_pending = 0;
			self->skip_mode = 0;
			if (self->play_ev) {
				struct timeval zero = { 0, 0 };
				evtimer_add(self->play_ev, &zero);
				self->timer_pending = 1;
			}
		} else {
			self->skip_mode = 1;
		}
	}
} // websocket_msg_cb()

static void
websocket_close_cb(struct evws_connection *evws, void *arg)
{
	struct proxy_player *self = arg;
	(void)evws;
	DEBUG("WebSocket player '%s' disconnected", self->name);
	self->websocket_state = 2; // closed
	self->evws = NULL;
	player_free(self);
} // websocket_close_cb()

static const char *
nice_addr(const char *addr)
{
	if (strncmp(addr, "::ffff:", 7) == 0)
		addr += 7;
	return addr;
}

static void
addr2str(struct sockaddr *sa, char *addr, size_t len)
{
	const char *nice;
	unsigned short port;
	size_t adlen;

	if (sa->sa_family == AF_INET) {
		struct sockaddr_in *s = (struct sockaddr_in *)sa;
		port = ntohs(s->sin_port);
		evutil_inet_ntop(AF_INET, &s->sin_addr, addr, len);
	} else { // AF_INET6
		struct sockaddr_in6 *s = (struct sockaddr_in6 *)sa;
		port = ntohs(s->sin6_port);
		evutil_inet_ntop(AF_INET6, &s->sin6_addr, addr, len);
		nice = nice_addr(addr);
		if (nice != addr) {
			size_t l = strlen(addr) - (nice - addr);
			memmove(addr, nice, l);
			addr[l] = 0;
		}
	}
	adlen = strlen(addr);
	snprintf(addr + adlen, len - adlen, ":%d", port);
}

const char base64[] =
	"ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	"abcdefghijklmnopqrstuvwxyz"
	"0123456789+/";

size_t base64_encode(const void *buf, size_t size, void *enc, size_t esize)
{
	size_t ret = 0;
	size_t rem = size;
	const unsigned char *p = buf;
	unsigned char *o = enc;
	esize -= 1; // '0' space

	while (rem >= 3 && esize >= 4) {
		*o++ = base64[p[0] >> 2];
		*o++ = base64[((p[0] & 0x03) << 4) | (p[1] >> 4)];
		*o++ = base64[((p[1] & 0x0F) << 2) | (p[2] >> 6)];
		*o++ = base64[p[2] & 0x3F];
		p += 3;
		rem -= 3;
		ret += 4;
		esize -= 4;
	}
	if (rem > 0 && esize >= 4) {
		*o++ = base64[p[0] >> 2];
		if (rem == 1) {
			*o++ = base64[(p[0] & 0x03) << 4];
			*o++ = '=';
		} else {
			*o++ = base64[((p[0] & 0x03) << 4) | (p[1] >> 4)];
			*o++ = base64[(p[1] & 0x0F) << 2];
		}
		*o++ = '=';
		ret += 4;
	}
	*o = '\0';

	return ret;
}

// callback for creating new SSL connection wrapped in OpenSSL bufferevent
static struct bufferevent *bevcb(struct event_base *base, void *arg) {
	struct bufferevent *r;
	SSL_CTX *ctx = (SSL_CTX *)arg;
	r = bufferevent_openssl_socket_new(base, -1, SSL_new(ctx),
		BUFFEREVENT_SSL_ACCEPTING, BEV_OPT_CLOSE_ON_FREE);
	return r;
} // bevcb()


static void
player_free(struct proxy_player *self)
{
	if (!self)
		return;
	if (self->play_ev) {
		event_del(self->play_ev);
		event_free(self->play_ev);
		self->play_ev = NULL;
	}
	if (self->cur_data) {
		free(self->cur_data);
		self->cur_data = NULL;
	}
	if (self->hist) {
		fclose(self->hist);
		self->hist = NULL;
	}
	if (self->encrypt_pass) { free(self->encrypt_pass); self->encrypt_pass = NULL; }
	if (self->user) { free(self->user); self->user = NULL; }
	if (self->server_ip) { free(self->server_ip); self->server_ip = NULL; }
	free(self);
} // player_free()

static ssize_t read_string(FILE *f, char *buf, size_t size) {
	size_t r = 0;
	if (!f || !buf || !size) return -1;
	size -= 1; // preserve space of '\0' for string
	while (r < size) {
		int c = fgetc(f);
		if (c == EOF || c == 0) break;
		buf[r++] = (char)c;
	}
	buf[r] = 0;
	return (ssize_t)r;
}

static void
player_send_info(struct proxy_player *self)
{
	char buf[128];
	struct json_object *info = json_object_new_object();
	if (!info)
		return;

	json_object_object_add(info, "info", json_object_new_boolean(1));
	snprintf(buf, sizeof(buf), "%08lx-%04lx-%04lx-%04lx-%012lx",
		self->uuid[0], self->uuid[1], self->uuid[2], self->uuid[3], self->uuid[4]);
	json_object_object_add(info, "uuid", json_object_new_string(buf));
	json_object_object_add(info, "server_ip", json_object_new_string(self->server_ip));
	json_object_object_add(info, "server_port", json_object_new_int(self->port));
	json_object_object_add(info, "user", json_object_new_string(self->user));
	json_object_object_add(info, "cols", json_object_new_int(self->pty_cols));
	json_object_object_add(info, "rows", json_object_new_int(self->pty_rows));
	if (self->evws && self->websocket_state == 1)
		evws_send_text(self->evws, json_object_to_json_string_ext(info, 0));
	json_object_put(info);
}

static int
player_read_entry(struct proxy_player *self)
{
	struct timeval tv;
	char tag[3];
	size_t s;

	if (self->eof)
		return 0;
	if (fread(&tv, 1, sizeof(tv), self->hist) != sizeof(tv)) {
		self->eof = 1;
		return 0;
	}
	if (fread(tag, 1, 3, self->hist) != 3) {
		self->eof = 1;
		return 0;
	}
	if (fread(&s, 1, sizeof(s), self->hist) != sizeof(s) || s > PLAYER_MAX_CHUNK) {
		DEBUG("Corrupted record entry size %zu", s);
		self->eof = 1;
		return 0;
	}
	if (self->cur_data) {
		free(self->cur_data);
		self->cur_data = NULL;
	}
	if (s > 0) {
		self->cur_data = malloc(s);
		if (!self->cur_data || fread(self->cur_data, 1, s, self->hist) != s) {
			DEBUG("Corrupted record entry data");
			if (self->cur_data) {
				free(self->cur_data);
				self->cur_data = NULL;
			}
			self->eof = 1;
			return 0;
		}
	}
	self->cur_tv = tv;
	memcpy(self->cur_tag, tag, 3);
	self->cur_tag[3] = 0;
	self->cur_len = s;
	self->has_entry = 1;
	return 1;
}

static void
player_close(struct proxy_player *self)
{
	if (self->websocket_state == 1 && self->evws) {
		evws_close(self->evws, WS_CR_NORMAL);
	}
}

static void
player_send_current(struct proxy_player *self)
{
	if (!self->has_entry) {
		if (!player_read_entry(self)) {
			player_close(self);
			return;
		}
	}

	if (self->websocket_state == 1 && self->evws &&
	    strcmp(self->cur_tag, "<<") == 0 && self->cur_len > 0) {
		char *buf64 = malloc(((self->cur_len + 2) / 3) * 4 + 4);
		struct json_object *js;
		if (buf64) {
			double d_now = self->cur_tv.tv_sec + self->cur_tv.tv_usec / 1000000.0;
			base64_encode(self->cur_data, self->cur_len, buf64,
				((self->cur_len + 2) / 3) * 4 + 4);
			js = json_object_new_object();
			if (js) {
				json_object_object_add(js, "time",
					json_object_new_double(d_now - self->d_start));
				json_object_object_add(js, "data",
					json_object_new_string(buf64));
				evws_send_text(self->evws, json_object_to_json_string_ext(js,
					JSON_C_TO_STRING_NOSLASHESCAPE | JSON_C_TO_STRING_PLAIN));
				json_object_put(js);
			}
			free(buf64);
		}
	} else if (self->websocket_state == 1 && self->evws &&
	    strcmp(self->cur_tag, "RZ") == 0 &&
	    self->cur_len == sizeof(int) * 2 && self->cur_data) {
		int dims[2];
		double d_now = self->cur_tv.tv_sec + self->cur_tv.tv_usec / 1000000.0;
		struct json_object *js;
		memcpy(dims, self->cur_data, sizeof(dims));
		if (dims[0] > 0 && dims[1] > 0) {
			js = json_object_new_object();
			if (js) {
				json_object_object_add(js, "time",
					json_object_new_double(d_now - self->d_start));
				json_object_object_add(js, "cols",
					json_object_new_int(dims[0]));
				json_object_object_add(js, "rows",
					json_object_new_int(dims[1]));
				evws_send_text(self->evws, json_object_to_json_string_ext(js,
					JSON_C_TO_STRING_NOSLASHESCAPE | JSON_C_TO_STRING_PLAIN));
				json_object_put(js);
			}
		}
	}

	self->has_entry = 0;
	player_schedule_next(self);
}

static void
player_tick(struct proxy_player *self)
{
	if (self->websocket_state != 1 || !self->evws)
		return;

	if (!self->info_sent) {
		player_send_info(self);
		self->info_sent = 1;
		if (self->play_mode)
			player_schedule_next(self);
		return;
	}
	if (!self->play_mode)
		return;

	if (!self->has_entry) {
		if (!player_read_entry(self)) {
			player_close(self);
			return;
		}
	}
	player_send_current(self);
}

static void
player_timer_cb(evutil_socket_t fd, short what, void *arg)
{
	struct proxy_player *self = arg;
	(void)fd;
	(void)what;
	self->timer_pending = 0;
	player_tick(self);
}

static void
player_schedule_next(struct proxy_player *self)
{
	double d_now, dt;
	time_t sec;
	long usec;
	struct timeval tv;

	if (self->websocket_state != 1 || !self->evws)
		return;
	if (!self->play_mode || self->timer_pending)
		return;

	if (!self->has_entry) {
		if (!player_read_entry(self)) {
			player_close(self);
			return;
		}
	}

	d_now = self->cur_tv.tv_sec + self->cur_tv.tv_usec / 1000000.0;
	dt = d_now - self->d_prev;
	if (dt < 0.0)
		dt = 0.0;

	if (dt > 5.0) {
		char skip[100];
		snprintf(skip, sizeof(skip), "{\"skip\":%.2f}", dt);
		evws_send_text(self->evws, skip);
	}
	if (self->skip_mode) {
		self->skip_mode = 0;
		dt = 0.0;
	}
	self->d_prev = d_now;

	sec = (time_t)dt;
	usec = (long)((dt - (double)sec) * 1000000.0);
	if (usec < 0) usec = 0;
	if (usec >= 1000000) { sec++; usec = 0; }
	tv.tv_sec = sec;
	tv.tv_usec = usec;
	if (self->play_ev) {
		evtimer_add(self->play_ev, &tv);
		self->timer_pending = 1;
	}
}

static void web_play_cb(struct evhttp_request *req, void *arg)
{
	int http_err_code = HTTP_INTERNAL;
	unsigned long uuid[5];
	char *q_uuid = NULL;
	char *q_pass = NULL;
	char record_path[1024];
	char buf[1024];
	ssize_t len = 0;
	size_t s;
	unsigned long ruuid[5];
	struct proxy_player *pp = NULL;
	struct evhttp_connection *evcon;
	struct bufferevent *http_bev;
	evutil_socket_t fd;
	struct sockaddr_storage addr;
	socklen_t alen;
	gzFile gz = NULL;

	(void)arg;

	const char *uri = evhttp_request_get_uri(req);
	// Don't log any full URI (it has password in plain text) !!!
	// DEBUG("[%s]: %s", req->remote_host, req->uri);

	// Check GET variables
	struct evkeyvalq get_vars;
	int parsed_vars = 0;
	if (uri && evhttp_parse_query(req->uri, &get_vars) == 0) {
		const char *v;
		parsed_vars = 1;
		if ((v = evhttp_find_header(&get_vars, "uuid")) != NULL) q_uuid = strdup(v);
		if ((v = evhttp_find_header(&get_vars, "pass")) != NULL) q_pass = strdup(v);
	};
	if (parsed_vars)
		evhttp_clear_headers(&get_vars);

	if (!q_uuid || !q_pass) {
		DEBUG("Not found uuid, pass in request from %s", req->remote_host);
		http_err_code = HTTP_BADREQUEST; goto err;
	}

	// Check UUID
	if (5 != sscanf(q_uuid,"%lx-%lx-%lx-%lx-%lx",&uuid[0],&uuid[1],&uuid[2],&uuid[3],&uuid[4])) {
		http_err_code = HTTP_BADREQUEST; goto err;
	}

	// Check record file
	if (snprintf(record_path, sizeof(record_path), RECORD_UUID_FORMAT,
			opt_records_dir, uuid[0], uuid[1], uuid[2], uuid[3], uuid[4],
			opt_records_suffix) >= (int)sizeof(record_path)) {
		DEBUG("Record path too long");
		http_err_code = HTTP_NOTFOUND; goto err;
	}
	if (access(record_path, R_OK) != 0) {
		DEBUG("Can't found file %s", record_path);
		http_err_code = HTTP_NOTFOUND;
		goto err;
	}

	// Prepare player
	pp = calloc(1, sizeof(struct proxy_player));
	if (!pp) {
		DEBUG("Can't allocate memory for proxy_player");
		goto err;
	}
	pp->encrypt_pass = q_pass; q_pass = NULL;
	memcpy(&pp->uuid, &uuid, sizeof(uuid));

	// Decompress record into temporary seekable file
	gz = gzopen(record_path, "r");
	if (!gz) {
		DEBUG("Can't open record %s", record_path);
		http_err_code = HTTP_NOTFOUND;
		goto err;
	}
	pp->hist = tmpfile();
	if (!pp->hist) {
		DEBUG("Can't create tmpfile for record");
		goto err;
	}
	while (!gzeof(gz)) {
		int rlen = gzread(gz, buf, sizeof(buf));
		if (rlen < 0) {
			DEBUG("Error read gzipped history");
			goto err;
		}
		if (rlen > 0) {
			if ((size_t)rlen != fwrite(buf, 1, (size_t)rlen, pp->hist)) {
				DEBUG("Error write ungzipped history");
				goto err;
			}
		}
	}
	gzclose(gz); gz = NULL;
	fseek(pp->hist, 0, SEEK_SET);

	// Parse record header
	len = read_string(pp->hist, buf, sizeof(buf));
	if (len <= 0 || strcmp(buf, REC_HEADER_SIGN) != 0)
		goto err;
	len = read_string(pp->hist, buf, sizeof(buf));
	if (strcmp(buf, PROJECT_NAME) != 0)
		goto err;
	len = read_string(pp->hist, buf, sizeof(buf)); // PROJECT_VERSION
	if (len < 0)
		goto err;
	len = read_string(pp->hist, buf, sizeof(buf));
	if (len < 0)
		goto err;
	pp->server_ip = strdup(buf);
	if (fread(&pp->port, 1, sizeof(pp->port), pp->hist) != sizeof(pp->port))
		goto err;
	len = read_string(pp->hist, buf, sizeof(buf)); // websession name
	if (len < 0)
		goto err;
	len = read_string(pp->hist, buf, sizeof(buf));
	if (len < 0)
		goto err;
	pp->user = strdup(buf);
	if (fread(ruuid, 1, sizeof(ruuid), pp->hist) != sizeof(ruuid))
		goto err;
	if (fread(&pp->pty_cols, 1, sizeof(pp->pty_cols), pp->hist) != sizeof(pp->pty_cols))
		goto err;
	if (fread(&pp->pty_rows, 1, sizeof(pp->pty_rows), pp->hist) != sizeof(pp->pty_rows))
		goto err;
	if (fread(&s, 1, sizeof(s), pp->hist) != sizeof(s) || s != sizeof(struct timeval))
		goto err;
	if (fread(&pp->start_time, 1, sizeof(struct timeval), pp->hist) != sizeof(struct timeval))
		goto err;
	DEBUG("time_start: %ld", (long)pp->start_time.tv_sec);

	pp->d_start = pp->start_time.tv_sec + pp->start_time.tv_usec / 1000000.0;
	pp->d_prev = pp->d_start;

	// Client address
	evcon = evhttp_request_get_connection(req);
	if (evcon && (http_bev = evhttp_connection_get_bufferevent(evcon)) != NULL) {
		fd = bufferevent_getfd(http_bev);
		alen = sizeof(addr);
		if (fd >= 0 && getpeername(fd, (struct sockaddr *)&addr, &alen) == 0) {
			addr2str((struct sockaddr *)&addr, pp->name, sizeof(pp->name));
		} else {
			snprintf(pp->name, sizeof(pp->name), "unknown");
		}
	} else {
		snprintf(pp->name, sizeof(pp->name), "unknown");
	}

	pp->play_ev = evtimer_new(base, player_timer_cb, pp);
	if (!pp->play_ev) {
		DEBUG("Can't allocate player timer");
		goto err;
	}

	// Create WebSocket (on success req is owned by evws)
	pp->evws = evws_new_session(req, websocket_msg_cb, pp, 0);
	if (!pp->evws) {
		DEBUG("Failed to create websocket session");
		goto err_ws;
	}

	evws_connection_set_closecb(pp->evws, websocket_close_cb, pp);
	DEBUG("New client joined from [%s]", pp->name);
	pp->websocket_state = 1;
	pp->play_mode = 1;
	pp->timer_pending = 1;
	{
		struct timeval zero = { 0, 0 };
		evtimer_add(pp->play_ev, &zero);
	}

	goto exit;

err_ws:
	player_free(pp);
	pp = NULL;
	goto exit;
err:
	if (gz) { gzclose(gz); gz = NULL; }
	evhttp_send_error(req, http_err_code, NULL);
	player_free(pp);
	pp = NULL;

exit:
	if (q_uuid) free(q_uuid);
	if (q_pass) free(q_pass);
} // web_play_cb()


static void
web_root_cb(struct evhttp_request *req, void *arg)
{
	struct evbuffer *evb;

	(void)arg;
	evhttp_add_header(
		evhttp_request_get_output_headers(req), "Content-Type", "text/plain");

	DEBUG("[%s]: %s", req->remote_host, req->uri);

	evb = evbuffer_new();
	if (!evb) goto err;

	evbuffer_add_printf(evb, "Hello %s\n", req->remote_host);
	evbuffer_add_printf(evb, "This is %s records player v%s\n", PROJECT_SUBNAME, PROJECT_VERSION);
	evbuffer_add_printf(evb, "%s/%s\n", PROJECT_GIT, PROJECT_NAME);
	evhttp_send_reply(req, HTTP_OK, NULL, evb);
	evbuffer_free(evb);
	return;

err:
	evhttp_send_error(req, HTTP_NOTFOUND, NULL);
} // web_root_cb()


static void
signal_cb(evutil_socket_t fd, short event, void *arg)
{
	(void)event;
	DEBUG("%s signal received", strsignal(fd));
	event_base_loopbreak(arg);
	terminate = 1;
}


void print_help(const char *prog) {
	printf("%s (v%s) proxy records player \n", PROJECT_SUBNAME, PROJECT_VERSION);
	printf("Kuzin Andrey (%s) MIT - %s/%s\n", PROJECT_DATE, PROJECT_GIT, PROJECT_NAME);
	printf("libevent version: \"%s\"\n",event_get_version());
	printf("OpenSSL version: \"%s\"\n",SSLeay_version(SSLEAY_VERSION));
	printf("\nUsage: %s [options]\n", prog);
	printf("\t-f - foreground mode (daemonize by default)\n");
	printf("\t-l <ip> - listening IP (default: \"%s\")\n", opt_server_bind);
	printf("\t-p <port> - listening port (default: %d)\n", opt_server_port);
	printf("\t-k - insecure HTTP mode\n");
	printf("\t-a <fullchain.pem> - fullchain SSL cert PEM file (default: \"%s\")\n",opt_cert_full_chain);
	printf("\t-b <primary> - primary SSL cert PEM file (default: \"%s\")\n",opt_cert_primary);
	printf("\t-d <records_dir> - path to directory with records (default: \"%s\")\n", opt_records_dir);
	printf("\t-s <suffix> - records file suffix (default: \"%s\")\n", opt_records_suffix);
	exit(0);
} // print_help()

int
main(int argc, char **argv)
{
	SSL_CTX *ctx = NULL;

	// Parse program options
	int opt = 0;
	while ( (opt = getopt(argc, argv, "hfl:p:ka:b:d:s:")) != -1)
	switch (opt) {
		case 'h': print_help(argv[0]); break;
		case 'f': opt_foreground = 1; break;
		case 'l': opt_server_bind = optarg; break;
		case 'p': opt_server_port = atoi(optarg); break;
		case 'k': opt_use_ssl = 0; break;
		case 'a': opt_cert_full_chain = optarg; break;
		case 'b': opt_cert_primary = optarg; break;
		case 'd': opt_records_dir = optarg; break;
		case 's': opt_records_suffix = optarg; break;
		case '?':
			fprintf(stderr,"Unknown option: %c\n", optopt);
			return 1;
			break;
	}; // switch

	if (opt_use_ssl && -1 == access(opt_cert_full_chain, F_OK)) {
		fprintf(stderr, "ERROR: can't find file %s\n", opt_cert_full_chain);
		return 1;
	}

	if (opt_use_ssl && -1 == access(opt_cert_primary, F_OK)) {
		fprintf(stderr, "ERROR: can't find file %s\n", opt_cert_primary);
		return 1;
	}

	if (opt_server_port == 0) {
		fprintf(stderr, "ERROR: listening port can't be zero or parse failure\n");
		return 1;
	}

	// Ignore SIGPIPE: clients may disconnect while we send data
	signal(SIGPIPE, SIG_IGN);

	openlog(argv[0], LOG_PID, LOG_DAEMON);

	DEBUG("libevent version: \"%s\"",event_get_version());

	// Init OpenSSL
	if (opt_use_ssl) {
		SSL_library_init();
		SSL_load_error_strings();
		OpenSSL_add_all_algorithms();
		DEBUG("OpenSSL version: \"%s\"",SSLeay_version(SSLEAY_VERSION));
	}

	base = event_base_new();
	if (!base) {
		DEBUG("Can't create event_base");
		return 1;
	}

	http_server = evhttp_new(base);
	if (!http_server) {
		DEBUG("Can't create evhttp");
		return 1;
	}

	// Init OpenSSL TLS context
	if (opt_use_ssl) {
		ctx = SSL_CTX_new (TLS_server_method());
		if (!ctx) DIE_OPENSSL("SSL_CTX_new");

		if (1 != SSL_CTX_use_certificate_chain_file(ctx, opt_cert_full_chain))
			DIE_OPENSSL("SSL_CTX_use_certificate_chain_file");

		if (1 != SSL_CTX_use_PrivateKey_file(ctx, opt_cert_primary, SSL_FILETYPE_PEM))
			DIE_OPENSSL("SSL_CTX_use_PrivateKey_file");

		if (1 != SSL_CTX_check_private_key(ctx))
			DIE_OPENSSL("SSL_CTX_check_private_key");
	}

	if (!evhttp_bind_socket_with_handle(http_server, opt_server_bind, opt_server_port)) {
		DEBUG("Can't bind to port %d", opt_server_port);
	}

	if (opt_use_ssl) {
		evhttp_set_bevcb(http_server, bevcb, ctx); // magic for use SSL in evhttp
	}

	evhttp_set_cb(http_server, "/", web_root_cb, NULL);
	evhttp_set_cb(http_server, "/play", web_play_cb, NULL);

	DEBUG("%s server start listening on %s:%d ...", argv[0], opt_server_bind, opt_server_port);

	if (!opt_foreground) {
		if (daemon(0, 0) != 0) {
			fprintf(stderr,"Can't daemonize process!\n");
			goto exit;
		};
	}

	sig_int = evsignal_new(base, SIGINT, signal_cb, base);
	event_add(sig_int, NULL);
	sig_term = evsignal_new(base, SIGTERM, signal_cb, base);
	event_add(sig_term, NULL);

	event_base_dispatch(base);
	evhttp_free(http_server);
exit:
	terminate = 1;

	event_free(sig_int);
	event_free(sig_term);
	event_base_free(base);

	if (opt_use_ssl) {
		SSL_CTX_free(ctx);
		EVP_cleanup();
	}

	libevent_global_shutdown();

	DEBUG("%s exiting", argv[0]);
	closelog();
	return 0;
}
