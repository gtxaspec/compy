#include <compy/auth.h>

#include <compy/context.h>
#include <compy/types/header.h>
#include <compy/types/header_map.h>
#include <compy/types/request.h>
#include <compy/types/status_code.h>

#include <compy/priv/md5.h>

#include <assert.h>
#include <ctype.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include <unistd.h>
#ifdef __linux__
#include <sys/syscall.h>
#endif

/* --- Digest auth --- */

#define NONCE_LEN 41 /* 8 hex timestamp + '-' + 32 hex digest */
/* A captured Authorization header stays replayable this long: the nonce is
 * stateless, so there is no per-client use counter to retire it earlier. */
#define NONCE_WINDOW_SEC 60
#define MAX_REALM        128

/*
 * qop=auth answers carry a client nonce (cnonce) and a request counter (nc)
 * that must grow with every request. Nonces here are shared by every client
 * challenged in the same second, so the counter is tracked per (nonce,
 * cnonce), not per nonce: two clients on one nonce each start at nc=1.
 * Entries outlive their nonce's window by nothing; a full table evicts the
 * oldest, which can only let that one pair's next answer through again.
 */
#define NC_SLOTS 128

typedef struct {
    char nonce[NONCE_LEN + 1];
    uint8_t cnonce_md5[16];
    uint32_t nc;
    uint32_t ts;
} NcSlot;

struct Compy_Auth {
    char realm[MAX_REALM];
    uint8_t secret[16];
    Compy_CredentialLookup lookup;
    void *user_data;
    pthread_mutex_t nc_lock;
    NcSlot nc_slots[NC_SLOTS];
};

/*
 * Nonces are stateless: hex(now) '-' MD5(secret:hex(now)). Validation
 * recomputes the digest and checks freshness, so nothing mutates on
 * either the challenge or the verify path. A single mutable
 * last-issued nonce (the previous design) livelocks under concurrent
 * handshakes: every challenge for client B invalidates the nonce
 * client A is about to answer with.
 */
static void
make_nonce(const Compy_Auth *self, uint32_t ts, char out[NONCE_LEN + 1]) {
    char tshex[9];
    snprintf(tshex, sizeof tshex, "%08x", ts);
    uint8_t buf[sizeof self->secret + 1 + 8];
    memcpy(buf, self->secret, sizeof self->secret);
    buf[sizeof self->secret] = ':';
    memcpy(buf + sizeof self->secret + 1, tshex, 8);
    char digest[33];
    compy_md5_hex(buf, sizeof buf, digest);
    snprintf(out, NONCE_LEN + 1, "%s-%s", tshex, digest);
}

typedef enum { NONCE_OK, NONCE_STALE, NONCE_BAD } NonceState;

static NonceState nonce_check(const Compy_Auth *self, const char *nonce) {
    if (strlen(nonce) != NONCE_LEN || nonce[8] != '-') {
        return NONCE_BAD;
    }
    uint32_t ts = (uint32_t)strtoul(nonce, NULL, 16);
    char expect[NONCE_LEN + 1];
    make_nonce(self, ts, expect);
    uint8_t diff = 0;
    for (size_t i = 0; i < NONCE_LEN; i++) {
        diff |= (uint8_t)(nonce[i] ^ expect[i]);
    }
    if (diff != 0) {
        return NONCE_BAD;
    }
    uint32_t now = (uint32_t)time(NULL);
    if (now - ts > NONCE_WINDOW_SEC && ts - now > 2) {
        return NONCE_STALE;
    }
    return NONCE_OK;
}

static int generate_secret(uint8_t *raw, size_t raw_len) {

#if defined(__linux__) && defined(SYS_getrandom)
    if (syscall(SYS_getrandom, raw, raw_len, 0) == (long)raw_len) {
        return 0;
    }
#endif

    FILE *f = fopen("/dev/urandom", "r");
    if (!f) {
        return -1;
    }
    size_t n = fread(raw, 1, raw_len, f);
    fclose(f);
    if (n != raw_len) {
        return -1;
    }
    return 0;
}

static void explicit_bzero_fallback(void *buf, size_t len) {
    volatile uint8_t *p = buf;
    while (len--) {
        *p++ = 0;
    }
}

Compy_Auth *Compy_Auth_new(
    const char *realm, Compy_CredentialLookup lookup, void *user_data) {
    assert(realm);
    assert(lookup);

    Compy_Auth *self = malloc(sizeof *self);
    assert(self);

    strncpy(self->realm, realm, sizeof(self->realm) - 1);
    self->realm[sizeof(self->realm) - 1] = '\0';
    self->lookup = lookup;
    self->user_data = user_data;
    memset(self->nc_slots, 0, sizeof self->nc_slots);
    pthread_mutex_init(&self->nc_lock, NULL);

    if (generate_secret(self->secret, sizeof self->secret) != 0) {
        free(self);
        return NULL;
    }

    return self;
}

void Compy_Auth_free(Compy_Auth *self) {
    assert(self);
    pthread_mutex_destroy(&self->nc_lock);
    free(self);
}

void compy_digest_response(
    char out[restrict 33], const char *username, const char *realm,
    const char *password, const char *nonce, const char *method,
    const char *uri) {
    /*
     * RFC 2617 Section 3.2.2:
     * HA1 = MD5(username:realm:password)
     * HA2 = MD5(method:uri)
     * response = MD5(HA1:nonce:HA2)
     */
    char ha1[33], ha2[33];
    char buf[1024];

    snprintf(buf, sizeof buf, "%s:%s:%s", username, realm, password);
    compy_md5_hex((const uint8_t *)buf, strlen(buf), ha1);

    snprintf(buf, sizeof buf, "%s:%s", method, uri);
    compy_md5_hex((const uint8_t *)buf, strlen(buf), ha2);

    snprintf(buf, sizeof buf, "%s:%s:%s", ha1, nonce, ha2);
    compy_md5_hex((const uint8_t *)buf, strlen(buf), out);
}

void compy_digest_response_qop(
    char out[restrict 33], const char *username, const char *realm,
    const char *password, const char *nonce, const char *nc, const char *cnonce,
    const char *method, const char *uri) {
    /*
     * RFC 7616 Section 3.4.1, qop=auth:
     * response = MD5(HA1:nonce:nc:cnonce:auth:HA2)
     */
    char ha1[33], ha2[33];
    char buf[1024];

    snprintf(buf, sizeof buf, "%s:%s:%s", username, realm, password);
    compy_md5_hex((const uint8_t *)buf, strlen(buf), ha1);

    snprintf(buf, sizeof buf, "%s:%s", method, uri);
    compy_md5_hex((const uint8_t *)buf, strlen(buf), ha2);

    snprintf(
        buf, sizeof buf, "%s:%s:%s:%s:auth:%s", ha1, nonce, nc, cnonce, ha2);
    compy_md5_hex((const uint8_t *)buf, strlen(buf), out);
    explicit_bzero_fallback(buf, sizeof buf);
}

/*
 * One auth-param of a Digest credentials list (RFC 7235 Section 2.1):
 * name BWS "=" BWS ( token / quoted-string ). Names are returned as sent
 * (compared case-insensitively by the caller); a quoted-string's
 * quoted-pairs (RFC 7230 Section 3.2.6) are unescaped. Returns -1 at the
 * end of the list or on a malformed parameter, which ends parsing.
 */
static bool is_ows(char c) {
    return c == ' ' || c == '\t';
}

static int parse_digest_param(
    const char **p, char *key, size_t key_max, char *value, size_t value_max) {
    const char *s = *p;

    while (is_ows(*s) || *s == ',') {
        s++;
    }
    if (*s == '\0') {
        return -1;
    }

    size_t ki = 0;
    while (*s && *s != '=' && *s != ',' && !is_ows(*s)) {
        if (ki < key_max - 1) {
            key[ki++] = *s;
        }
        s++;
    }
    key[ki] = '\0';
    while (is_ows(*s)) {
        s++;
    }
    if (ki == 0 || *s != '=') {
        return -1;
    }
    s++;
    while (is_ows(*s)) {
        s++;
    }

    size_t vi = 0;
    if (*s == '"') {
        s++;
        while (*s && *s != '"') {
            if (*s == '\\' && s[1] != '\0') {
                s++;
            }
            if (vi < value_max - 1) {
                value[vi++] = *s;
            }
            s++;
        }
        if (*s != '"') {
            return -1;
        }
        s++;
    } else {
        while (*s && *s != ',' && !is_ows(*s)) {
            if (vi < value_max - 1) {
                value[vi++] = *s;
            }
            s++;
        }
    }
    value[vi] = '\0';

    *p = s;
    return 0;
}

/*
 * The digest only proves the client knew the password for the `uri` it
 * signed, so that uri has to be the one being requested. Clients differ on
 * absolute vs path-only forms between the request line and the header, so
 * the scheme and authority are dropped from both sides and the rest must be
 * identical.
 */
static const char *uri_path(const char *uri, size_t len, size_t *path_len) {
    const char *end = uri + len;
    const char *sep = memchr(uri, ':', len);
    if (sep && end - sep >= 3 && sep[1] == '/' && sep[2] == '/' &&
        !memchr(uri, '/', (size_t)(sep - uri))) {
        const char *slash = memchr(sep + 3, '/', (size_t)(end - (sep + 3)));
        if (!slash) {
            *path_len = 1;
            return "/";
        }
        uri = slash;
    }
    *path_len = (size_t)(end - uri);
    return uri;
}

/*
 * live555 (openRTSP, VLC) signs every request with the session base URL, so
 * a track SETUP ("/ch0/video") arrives with the stream's uri ("/ch0/"). A
 * stream's uri therefore also covers its direct children; never the root,
 * and never a uri with a query.
 */
static bool uri_matches_request(const char *header_uri, CharSlice99 request) {
    size_t a_len, b_len;
    const char *a = uri_path(header_uri, strlen(header_uri), &a_len);
    const char *b = uri_path(request.ptr, request.len, &b_len);
    if (a_len == b_len && memcmp(a, b, a_len) == 0) {
        return true;
    }
    if (a_len > 1 && a[a_len - 1] == '/') {
        a_len--;
    }
    if (b_len > 1 && b[b_len - 1] == '/') {
        b_len--;
    }
    if (a_len > 1 && a_len == b_len && memcmp(a, b, a_len) == 0) {
        return true;
    }
    if (a_len <= 1 || memchr(a, '?', a_len) || b_len <= a_len ||
        memcmp(a, b, a_len) != 0 || b[a_len] != '/') {
        return false;
    }
    return b_len > a_len + 1 && !memchr(b + a_len + 1, '/', b_len - a_len - 1);
}

/*
 * Records nc for (nonce, cnonce) and says whether it is new: an nc not above
 * the last one seen for that pair is a replay. Called only for an answer
 * whose digest already checked out, so a forged answer cannot fill the table.
 */
static bool
nc_fresh(Compy_Auth *self, const char *nonce, const char *cnonce, uint32_t nc) {
    uint8_t cmd5[16];
    char hex[33];
    compy_md5_hex((const uint8_t *)cnonce, strlen(cnonce), hex);
    for (int i = 0; i < 16; i++) {
        unsigned v;
        sscanf(hex + 2 * i, "%2x", &v);
        cmd5[i] = (uint8_t)v;
    }
    uint32_t now = (uint32_t)time(NULL);

    pthread_mutex_lock(&self->nc_lock);
    NcSlot *victim = &self->nc_slots[0];
    for (int i = 0; i < NC_SLOTS; i++) {
        NcSlot *slot = &self->nc_slots[i];
        if (slot->nonce[0] && strcmp(slot->nonce, nonce) == 0 &&
            memcmp(slot->cnonce_md5, cmd5, 16) == 0) {
            bool fresh = nc > slot->nc;
            if (fresh) {
                slot->nc = nc;
                slot->ts = now;
            }
            pthread_mutex_unlock(&self->nc_lock);
            return fresh;
        }
        if (!slot->nonce[0] || now - slot->ts > NONCE_WINDOW_SEC) {
            victim = slot;
        } else if (victim->nonce[0] && slot->ts < victim->ts) {
            victim = slot;
        }
    }
    snprintf(victim->nonce, sizeof victim->nonce, "%s", nonce);
    memcpy(victim->cnonce_md5, cmd5, 16);
    victim->nc = nc;
    victim->ts = now;
    pthread_mutex_unlock(&self->nc_lock);
    return true;
}

static bool is_nc(const char *s) {
    if (strlen(s) != 8) {
        return false;
    }
    for (int i = 0; i < 8; i++) {
        if (!isxdigit((unsigned char)s[i])) {
            return false;
        }
    }
    return true;
}

int compy_auth_check(
    Compy_Auth *self, Compy_Context *ctx, const Compy_Request *req) {
    assert(self);
    assert(ctx);
    assert(req);

    bool stale = false;
    CharSlice99 auth_value;
    if (!Compy_HeaderMap_find(
            &req->header_map, COMPY_HEADER_AUTHORIZATION, &auth_value)) {
        goto challenge;
    }

    /* Must start with "Digest " */
    const char *digest_prefix = "Digest ";
    const size_t prefix_len = strlen(digest_prefix);
    if (auth_value.len < prefix_len ||
        strncasecmp(auth_value.ptr, digest_prefix, prefix_len) != 0) {
        goto challenge;
    }

    /* Parse Digest parameters */
    char username[256] = {0};
    char realm[MAX_REALM] = {0};
    char nonce[NONCE_LEN + 1] = {0};
    char uri[512] = {0};
    char response[33] = {0};
    char qop[16] = {0};
    char nc[16] = {0};
    char cnonce[128] = {0};
    char algorithm[32] = {0};
    bool have_qop = false, have_nc = false, have_cnonce = false;

    /* Null-terminate for parsing */
    char auth_str[1024];
    size_t copy_len = auth_value.len - prefix_len < sizeof(auth_str) - 1
                          ? auth_value.len - prefix_len
                          : sizeof(auth_str) - 1;
    memcpy(auth_str, auth_value.ptr + prefix_len, copy_len);
    auth_str[copy_len] = '\0';

    const char *p = auth_str;
    char key[64], value[512];
    while (parse_digest_param(&p, key, sizeof key, value, sizeof value) == 0) {
        /* auth-param names are case-insensitive (RFC 7235 Section 2.1) */
        if (strcasecmp(key, "username") == 0) {
            strncpy(username, value, sizeof(username) - 1);
        } else if (strcasecmp(key, "realm") == 0) {
            strncpy(realm, value, sizeof(realm) - 1);
        } else if (strcasecmp(key, "nonce") == 0) {
            strncpy(nonce, value, sizeof(nonce) - 1);
        } else if (strcasecmp(key, "uri") == 0) {
            strncpy(uri, value, sizeof(uri) - 1);
        } else if (strcasecmp(key, "response") == 0) {
            strncpy(response, value, sizeof(response) - 1);
        } else if (strcasecmp(key, "qop") == 0) {
            strncpy(qop, value, sizeof(qop) - 1);
            have_qop = true;
        } else if (strcasecmp(key, "nc") == 0) {
            strncpy(nc, value, sizeof(nc) - 1);
            have_nc = true;
        } else if (strcasecmp(key, "cnonce") == 0) {
            strncpy(cnonce, value, sizeof(cnonce) - 1);
            have_cnonce = true;
        } else if (strcasecmp(key, "algorithm") == 0) {
            strncpy(algorithm, value, sizeof(algorithm) - 1);
        }
    }

    /* Only MD5 is offered; an answer computed another way cannot match. */
    if (algorithm[0] && strcasecmp(algorithm, "MD5") != 0) {
        goto challenge;
    }
    /* qop=auth carries nc and cnonce; the RFC 2069 form carries neither.
     * Anything else (auth-int, or half of the qop set) is refused. */
    if (have_qop) {
        if (strcasecmp(qop, "auth") != 0 || !have_nc || !is_nc(nc) ||
            !have_cnonce || cnonce[0] == '\0') {
            goto challenge;
        }
    } else if (have_nc || have_cnonce) {
        goto challenge;
    }

    /* Validate required fields */
    if (username[0] == '\0' || nonce[0] == '\0' || uri[0] == '\0' ||
        response[0] == '\0') {
        goto challenge;
    }

    /* Verify realm matches */
    if (strcmp(realm, self->realm) != 0) {
        goto challenge;
    }

    if (!uri_matches_request(uri, req->start_line.uri)) {
        goto challenge;
    }

    /* Verify the nonce is ours and fresh */
    NonceState nonce_state = nonce_check(self, nonce);
    if (nonce_state != NONCE_OK) {
        stale = nonce_state == NONCE_STALE;
        goto challenge;
    }

    /* Look up password */
    char password[256];
    if (!self->lookup(username, password, sizeof password, self->user_data)) {
        explicit_bzero_fallback(password, sizeof password);
        goto challenge;
    }

    /* Extract method as C string */
    char method[32];
    size_t method_len = req->start_line.method.len < sizeof(method) - 1
                            ? req->start_line.method.len
                            : sizeof(method) - 1;
    memcpy(method, req->start_line.method.ptr, method_len);
    method[method_len] = '\0';

    /* Compute expected response */
    char expected[33];
    if (have_qop) {
        compy_digest_response_qop(
            expected, username, self->realm, password, nonce, nc, cnonce,
            method, uri);
    } else {
        compy_digest_response(
            expected, username, self->realm, password, nonce, method, uri);
    }

    /* Wipe password from stack immediately */
    explicit_bzero_fallback(password, sizeof password);

    /* Constant-time comparison to prevent timing attacks */
    uint8_t diff = 0;
    for (int i = 0; i < 32; i++) {
        diff |= (uint8_t)(expected[i] ^ response[i]);
    }

    if (diff != 0 || strlen(response) != 32) {
        goto challenge;
    }

    /* A qop answer replayed with an nc already seen is refused. The RFC 2069
     * form has no counter: it stays replayable within the nonce window. */
    if (have_qop &&
        !nc_fresh(self, nonce, cnonce, (uint32_t)strtoul(nc, NULL, 16))) {
        goto challenge;
    }

    return 0;

challenge:;
    /* Time-based nonce: fresh every second, valid for the window,
     * shared safely by any number of concurrent handshakes */
    char fresh[NONCE_LEN + 1];
    make_nonce(self, (uint32_t)time(NULL), fresh);
    compy_header(
        ctx, COMPY_HEADER_WWW_AUTHENTICATE,
        "Digest realm=\"%s\", nonce=\"%s\", algorithm=MD5, qop=\"auth\"%s",
        self->realm, fresh, stale ? ", stale=true" : "");
    compy_respond(ctx, COMPY_STATUS_UNAUTHORIZED, "Unauthorized");
    return -1;
}
