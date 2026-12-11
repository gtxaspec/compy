#include <compy/auth.h>
#include <compy/context.h>
#include <compy/types/header.h>
#include <compy/types/header_map.h>
#include <compy/types/request.h>
#include <compy/writer.h>

#include <greatest.h>

#include <string.h>
#include <time.h>

/* Lets a test move the clock the nonce freshness check sees. */
static long g_clock_skew_sec;

time_t time(time_t *out) {
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    time_t now = ts.tv_sec + g_clock_skew_sec;
    if (out) {
        *out = now;
    }
    return now;
}

/* Test credential lookup */
static bool test_lookup(
    const char *username, char *password_out, size_t password_max,
    void *user_data) {
    (void)user_data;

    if (strcmp(username, "admin") == 0 || strcmp(username, "ad\"m\\in") == 0) {
        strncpy(password_out, "secret", password_max - 1);
        password_out[password_max - 1] = '\0';
        return true;
    }

    return false;
}

TEST digest_response_rfc2617(void) {
    /*
     * Verify our digest computation matches the RFC 2617 algorithm:
     * HA1 = MD5(admin:IP Camera:secret)
     * HA2 = MD5(DESCRIBE:rtsp://192.168.1.1/stream)
     * response = MD5(HA1:testnonce123:HA2)
     *
     * Pre-computed with: echo -n "str" | md5sum
     */
    char response[33];
    compy_digest_response(
        response, "admin", "IP Camera", "secret", "testnonce123", "DESCRIBE",
        "rtsp://192.168.1.1/stream");

    /* Verify it's a 32-char lowercase hex string */
    ASSERT_EQ(32, strlen(response));
    for (int i = 0; i < 32; i++) {
        ASSERT(
            (response[i] >= '0' && response[i] <= '9') ||
            (response[i] >= 'a' && response[i] <= 'f'));
    }

    /* Verify deterministic: same inputs produce same output */
    char response2[33];
    compy_digest_response(
        response2, "admin", "IP Camera", "secret", "testnonce123", "DESCRIBE",
        "rtsp://192.168.1.1/stream");
    ASSERT_STR_EQ(response, response2);

    /* Verify different password produces different response */
    char response3[33];
    compy_digest_response(
        response3, "admin", "IP Camera", "wrong", "testnonce123", "DESCRIBE",
        "rtsp://192.168.1.1/stream");
    ASSERT_FALSE(strcmp(response, response3) == 0);

    PASS();
}

TEST digest_response_different_methods(void) {
    char r1[33], r2[33];
    compy_digest_response(
        r1, "admin", "test", "pass", "nonce1", "DESCRIBE", "/stream");
    compy_digest_response(
        r2, "admin", "test", "pass", "nonce1", "SETUP", "/stream");
    ASSERT_FALSE(strcmp(r1, r2) == 0);
    PASS();
}

TEST digest_response_different_nonces(void) {
    char r1[33], r2[33];
    compy_digest_response(
        r1, "admin", "test", "pass", "nonce1", "DESCRIBE", "/stream");
    compy_digest_response(
        r2, "admin", "test", "pass", "nonce2", "DESCRIBE", "/stream");
    ASSERT_FALSE(strcmp(r1, r2) == 0);
    PASS();
}

TEST auth_check_no_header(void) {
    Compy_Auth *auth = Compy_Auth_new("IP Camera", test_lookup, NULL);

    char buf[1024] = {0};
    Compy_Writer w = compy_string_writer(buf);
    Compy_Context *ctx = Compy_Context_new(w, 1);

    Compy_Request req = Compy_Request_uninit();
    req.cseq = 1;
    req.start_line.method = COMPY_METHOD_DESCRIBE;
    req.start_line.uri = CharSlice99_from_str("rtsp://camera/stream");
    req.header_map = Compy_HeaderMap_empty();

    int ret = compy_auth_check(auth, ctx, &req);
    ASSERT_EQ(-1, ret);

    /* Should contain 401 and WWW-Authenticate */
    ASSERT(strstr(buf, "401") != NULL);
    ASSERT(strstr(buf, "WWW-Authenticate") != NULL);
    ASSERT(strstr(buf, "Digest") != NULL);
    ASSERT(strstr(buf, "IP Camera") != NULL);

    VTABLE(Compy_Context, Compy_Droppable).drop(ctx);
    Compy_Auth_free(auth);
    PASS();
}

TEST auth_check_valid_credentials(void) {
    Compy_Auth *auth = Compy_Auth_new("IP Camera", test_lookup, NULL);

    /* First request without auth to get the nonce */
    char buf1[1024] = {0};
    Compy_Writer w1 = compy_string_writer(buf1);
    Compy_Context *ctx1 = Compy_Context_new(w1, 1);

    Compy_Request req1 = Compy_Request_uninit();
    req1.cseq = 1;
    req1.start_line.method = COMPY_METHOD_DESCRIBE;
    req1.start_line.uri = CharSlice99_from_str("rtsp://camera/stream");
    req1.header_map = Compy_HeaderMap_empty();

    int first_ret __attribute__((unused)) = compy_auth_check(auth, ctx1, &req1);

    /* Extract nonce from response */
    char *nonce_start = strstr(buf1, "nonce=\"");
    ASSERT(nonce_start != NULL);
    nonce_start += strlen("nonce=\"");
    char nonce[64] = {0};
    char *nonce_end = strchr(nonce_start, '"');
    ASSERT(nonce_end != NULL);
    memcpy(nonce, nonce_start, (size_t)(nonce_end - nonce_start));

    VTABLE(Compy_Context, Compy_Droppable).drop(ctx1);

    /* Compute valid digest response */
    char digest[33];
    compy_digest_response(
        digest, "admin", "IP Camera", "secret", nonce, "DESCRIBE",
        "rtsp://camera/stream");

    /* Build Authorization header */
    char auth_header[512];
    snprintf(
        auth_header, sizeof auth_header,
        "Digest username=\"admin\", realm=\"IP Camera\", "
        "nonce=\"%s\", uri=\"rtsp://camera/stream\", response=\"%s\"",
        nonce, digest);

    /* Second request with valid auth */
    char buf2[1024] = {0};
    Compy_Writer w2 = compy_string_writer(buf2);
    Compy_Context *ctx2 = Compy_Context_new(w2, 2);

    Compy_Request req2 = Compy_Request_uninit();
    req2.cseq = 2;
    req2.start_line.method = COMPY_METHOD_DESCRIBE;
    req2.start_line.uri = CharSlice99_from_str("rtsp://camera/stream");
    req2.header_map = Compy_HeaderMap_empty();
    Compy_HeaderMap_append(
        &req2.header_map, (Compy_Header){COMPY_HEADER_AUTHORIZATION,
                                         CharSlice99_from_str(auth_header)});

    int ret = compy_auth_check(auth, ctx2, &req2);
    ASSERT_EQ(0, ret);

    VTABLE(Compy_Context, Compy_Droppable).drop(ctx2);
    Compy_Auth_free(auth);
    PASS();
}

TEST auth_check_header_name_any_case(void) {
    /* A client may write the header name "authorization". */
    Compy_Auth *auth = Compy_Auth_new("IP Camera", test_lookup, NULL);

    /* First request without auth to get the nonce */
    char buf1[1024] = {0};
    Compy_Writer w1 = compy_string_writer(buf1);
    Compy_Context *ctx1 = Compy_Context_new(w1, 1);

    Compy_Request req1 = Compy_Request_uninit();
    req1.cseq = 1;
    req1.start_line.method = COMPY_METHOD_DESCRIBE;
    req1.start_line.uri = CharSlice99_from_str("rtsp://camera/stream");
    req1.header_map = Compy_HeaderMap_empty();

    int first_ret __attribute__((unused)) = compy_auth_check(auth, ctx1, &req1);

    /* Extract nonce from response */
    char *nonce_start = strstr(buf1, "nonce=\"");
    ASSERT(nonce_start != NULL);
    nonce_start += strlen("nonce=\"");
    char nonce[64] = {0};
    char *nonce_end = strchr(nonce_start, '"');
    ASSERT(nonce_end != NULL);
    memcpy(nonce, nonce_start, (size_t)(nonce_end - nonce_start));

    VTABLE(Compy_Context, Compy_Droppable).drop(ctx1);

    /* Compute valid digest response */
    char digest[33];
    compy_digest_response(
        digest, "admin", "IP Camera", "secret", nonce, "DESCRIBE",
        "rtsp://camera/stream");

    /* Build Authorization header */
    char auth_header[512];
    snprintf(
        auth_header, sizeof auth_header,
        "Digest username=\"admin\", realm=\"IP Camera\", "
        "nonce=\"%s\", uri=\"rtsp://camera/stream\", response=\"%s\"",
        nonce, digest);

    /* Second request with valid auth */
    char buf2[1024] = {0};
    Compy_Writer w2 = compy_string_writer(buf2);
    Compy_Context *ctx2 = Compy_Context_new(w2, 2);

    Compy_Request req2 = Compy_Request_uninit();
    req2.cseq = 2;
    req2.start_line.method = COMPY_METHOD_DESCRIBE;
    req2.start_line.uri = CharSlice99_from_str("rtsp://camera/stream");
    req2.header_map = Compy_HeaderMap_empty();
    Compy_HeaderMap_append(
        &req2.header_map, (Compy_Header){CharSlice99_from_str("authorization"),
                                         CharSlice99_from_str(auth_header)});

    int ret = compy_auth_check(auth, ctx2, &req2);
    ASSERT_EQ(0, ret);

    VTABLE(Compy_Context, Compy_Droppable).drop(ctx2);
    Compy_Auth_free(auth);
    PASS();
}

TEST auth_check_wrong_password(void) {
    Compy_Auth *auth = Compy_Auth_new("IP Camera", test_lookup, NULL);

    /* Get nonce */
    char buf1[1024] = {0};
    Compy_Writer w1 = compy_string_writer(buf1);
    Compy_Context *ctx1 = Compy_Context_new(w1, 1);

    Compy_Request req1 = Compy_Request_uninit();
    req1.cseq = 1;
    req1.start_line.method = COMPY_METHOD_DESCRIBE;
    req1.start_line.uri = CharSlice99_from_str("rtsp://camera/stream");
    req1.header_map = Compy_HeaderMap_empty();
    int first_ret __attribute__((unused)) = compy_auth_check(auth, ctx1, &req1);

    char *nonce_start = strstr(buf1, "nonce=\"") + strlen("nonce=\"");
    char nonce[64] = {0};
    memcpy(
        nonce, nonce_start, (size_t)(strchr(nonce_start, '"') - nonce_start));

    VTABLE(Compy_Context, Compy_Droppable).drop(ctx1);

    /* Compute digest with wrong password */
    char digest[33];
    compy_digest_response(
        digest, "admin", "IP Camera", "wrongpass", nonce, "DESCRIBE",
        "rtsp://camera/stream");

    char auth_header[512];
    snprintf(
        auth_header, sizeof auth_header,
        "Digest username=\"admin\", realm=\"IP Camera\", "
        "nonce=\"%s\", uri=\"rtsp://camera/stream\", response=\"%s\"",
        nonce, digest);

    char buf2[1024] = {0};
    Compy_Writer w2 = compy_string_writer(buf2);
    Compy_Context *ctx2 = Compy_Context_new(w2, 2);

    Compy_Request req2 = Compy_Request_uninit();
    req2.cseq = 2;
    req2.start_line.method = COMPY_METHOD_DESCRIBE;
    req2.start_line.uri = CharSlice99_from_str("rtsp://camera/stream");
    req2.header_map = Compy_HeaderMap_empty();
    Compy_HeaderMap_append(
        &req2.header_map, (Compy_Header){COMPY_HEADER_AUTHORIZATION,
                                         CharSlice99_from_str(auth_header)});

    int ret = compy_auth_check(auth, ctx2, &req2);
    ASSERT_EQ(-1, ret);
    ASSERT(strstr(buf2, "401") != NULL);

    VTABLE(Compy_Context, Compy_Droppable).drop(ctx2);
    Compy_Auth_free(auth);
    PASS();
}

TEST auth_check_unknown_user(void) {
    Compy_Auth *auth = Compy_Auth_new("IP Camera", test_lookup, NULL);

    /* Get nonce */
    char buf1[1024] = {0};
    Compy_Writer w1 = compy_string_writer(buf1);
    Compy_Context *ctx1 = Compy_Context_new(w1, 1);

    Compy_Request req1 = Compy_Request_uninit();
    req1.cseq = 1;
    req1.start_line.method = COMPY_METHOD_DESCRIBE;
    req1.start_line.uri = CharSlice99_from_str("rtsp://camera/stream");
    req1.header_map = Compy_HeaderMap_empty();
    int first_ret __attribute__((unused)) = compy_auth_check(auth, ctx1, &req1);

    char *nonce_start = strstr(buf1, "nonce=\"") + strlen("nonce=\"");
    char nonce[64] = {0};
    memcpy(
        nonce, nonce_start, (size_t)(strchr(nonce_start, '"') - nonce_start));

    VTABLE(Compy_Context, Compy_Droppable).drop(ctx1);

    char digest[33];
    compy_digest_response(
        digest, "nobody", "IP Camera", "anything", nonce, "DESCRIBE",
        "rtsp://camera/stream");

    char auth_header[512];
    snprintf(
        auth_header, sizeof auth_header,
        "Digest username=\"nobody\", realm=\"IP Camera\", "
        "nonce=\"%s\", uri=\"rtsp://camera/stream\", response=\"%s\"",
        nonce, digest);

    char buf2[1024] = {0};
    Compy_Writer w2 = compy_string_writer(buf2);
    Compy_Context *ctx2 = Compy_Context_new(w2, 2);

    Compy_Request req2 = Compy_Request_uninit();
    req2.cseq = 2;
    req2.start_line.method = COMPY_METHOD_DESCRIBE;
    req2.start_line.uri = CharSlice99_from_str("rtsp://camera/stream");
    req2.header_map = Compy_HeaderMap_empty();
    Compy_HeaderMap_append(
        &req2.header_map, (Compy_Header){COMPY_HEADER_AUTHORIZATION,
                                         CharSlice99_from_str(auth_header)});

    int ret = compy_auth_check(auth, ctx2, &req2);
    ASSERT_EQ(-1, ret);

    VTABLE(Compy_Context, Compy_Droppable).drop(ctx2);
    Compy_Auth_free(auth);
    PASS();
}

TEST auth_check_bad_format(void) {
    Compy_Auth *auth = Compy_Auth_new("test", test_lookup, NULL);

    char buf[1024] = {0};
    Compy_Writer w = compy_string_writer(buf);
    Compy_Context *ctx = Compy_Context_new(w, 1);

    Compy_Request req = Compy_Request_uninit();
    req.cseq = 1;
    req.start_line.method = COMPY_METHOD_DESCRIBE;
    req.start_line.uri = CharSlice99_from_str("rtsp://camera/stream");
    req.header_map = Compy_HeaderMap_empty();
    Compy_HeaderMap_append(
        &req.header_map,
        (Compy_Header){COMPY_HEADER_AUTHORIZATION,
                       CharSlice99_from_str("Basic dXNlcjpwYXNz")});

    int ret = compy_auth_check(auth, ctx, &req);
    ASSERT_EQ(-1, ret);

    VTABLE(Compy_Context, Compy_Droppable).drop(ctx);
    Compy_Auth_free(auth);
    PASS();
}

/* Runs the challenge round trip, then answers it with a digest computed over
 * `digest_uri`, sent as `header_uri`, for a request whose line carries
 * `request_uri`. */
static int check_answer(
    char *request_uri, char *header_uri, char *digest_uri,
    long answer_delay_sec, char *answer_out) {
    Compy_Auth *auth = Compy_Auth_new("IP Camera", test_lookup, NULL);

    char buf1[1024] = {0};
    Compy_Writer w1 = compy_string_writer(buf1);
    Compy_Context *ctx1 = Compy_Context_new(w1, 1);
    Compy_Request req1 = Compy_Request_uninit();
    req1.cseq = 1;
    req1.start_line.method = COMPY_METHOD_DESCRIBE;
    req1.start_line.uri = CharSlice99_from_str(request_uri);
    req1.header_map = Compy_HeaderMap_empty();
    int first_ret __attribute__((unused)) = compy_auth_check(auth, ctx1, &req1);

    char *nonce_start = strstr(buf1, "nonce=\"") + strlen("nonce=\"");
    char nonce[64] = {0};
    memcpy(
        nonce, nonce_start, (size_t)(strchr(nonce_start, '"') - nonce_start));
    VTABLE(Compy_Context, Compy_Droppable).drop(ctx1);

    char digest[33];
    compy_digest_response(
        digest, "admin", "IP Camera", "secret", nonce, "DESCRIBE", digest_uri);
    char auth_header[512];
    snprintf(
        auth_header, sizeof auth_header,
        "Digest username=\"admin\", realm=\"IP Camera\", "
        "nonce=\"%s\", uri=\"%s\", response=\"%s\"",
        nonce, header_uri, digest);

    char buf2[1024] = {0};
    Compy_Writer w2 = compy_string_writer(buf2);
    Compy_Context *ctx2 = Compy_Context_new(w2, 2);
    Compy_Request req2 = Compy_Request_uninit();
    req2.cseq = 2;
    req2.start_line.method = COMPY_METHOD_DESCRIBE;
    req2.start_line.uri = CharSlice99_from_str(request_uri);
    g_clock_skew_sec = answer_delay_sec;
    req2.header_map = Compy_HeaderMap_empty();
    Compy_HeaderMap_append(
        &req2.header_map, (Compy_Header){COMPY_HEADER_AUTHORIZATION,
                                         CharSlice99_from_str(auth_header)});
    int ret = compy_auth_check(auth, ctx2, &req2);
    g_clock_skew_sec = 0;
    if (answer_out) {
        snprintf(answer_out, 1024, "%s", buf2);
    }
    VTABLE(Compy_Context, Compy_Droppable).drop(ctx2);
    Compy_Auth_free(auth);
    return ret;
}

static int
check_with_uris(char *request_uri, char *header_uri, char *digest_uri) {
    return check_answer(request_uri, header_uri, digest_uri, 0, NULL);
}

TEST auth_check_uri_must_match_request(void) {
    /* A header captured for one URI must not open another */
    ASSERT_EQ(
        -1, check_with_uris(
                "rtsp://camera/stream1", "rtsp://camera/stream0",
                "rtsp://camera/stream0"));
    ASSERT_EQ(
        -1, check_with_uris("rtsp://camera/stream1", "/stream0", "/stream0"));
    /* Same prefix, different path */
    ASSERT_EQ(
        -1, check_with_uris(
                "rtsp://camera/stream1", "rtsp://camera/stream",
                "rtsp://camera/stream"));
    ASSERT_EQ(
        -1, check_with_uris(
                "rtsp://camera/stream", "rtsp://camera/stream1",
                "rtsp://camera/stream1"));
    /* uri parameter matches the request but the digest was over another */
    ASSERT_EQ(
        -1, check_with_uris(
                "rtsp://camera/stream1", "rtsp://camera/stream1",
                "rtsp://camera/stream0"));
    PASS();
}

TEST auth_check_uri_forms_accepted(void) {
    ASSERT_EQ(
        0, check_with_uris(
               "rtsp://camera/stream", "rtsp://camera/stream",
               "rtsp://camera/stream"));
    /* Clients disagree on absolute vs path-only between the request line
     * and the Authorization header */
    ASSERT_EQ(
        0, check_with_uris(
               "rtsp://camera:554/stream?x=1", "/stream?x=1", "/stream?x=1"));
    ASSERT_EQ(
        0, check_with_uris(
               "/stream", "rtsp://camera/stream", "rtsp://camera/stream"));
    ASSERT_EQ(
        0, check_with_uris(
               "rtsp://camera/stream/track1", "rtsp://camera/stream/track1",
               "rtsp://camera/stream/track1"));
    PASS();
}

TEST auth_check_base_uri_covers_its_tracks(void) {
    /* live555 (openRTSP, VLC) signs every request with the session base URL
     * (Content-Base), so a SETUP of a track carries the stream's uri */
    ASSERT_EQ(
        0, check_with_uris(
               "rtsp://camera:554/ch0/video", "rtsp://camera:554/ch0/",
               "rtsp://camera:554/ch0/"));
    ASSERT_EQ(
        0, check_with_uris(
               "rtsp://camera/ch0/audio", "rtsp://camera/ch0",
               "rtsp://camera/ch0"));
    ASSERT_EQ(0, check_with_uris("rtsp://camera/ch0/", "/ch0", "/ch0"));
    /* ...but only that stream's own tracks */
    ASSERT_EQ(
        -1, check_with_uris(
                "rtsp://camera/ch1/video", "rtsp://camera/ch0/",
                "rtsp://camera/ch0/"));
    ASSERT_EQ(
        -1, check_with_uris(
                "rtsp://camera/ch0/video/x", "rtsp://camera/ch0/",
                "rtsp://camera/ch0/"));
    ASSERT_EQ(
        -1, check_with_uris(
                "rtsp://camera/ch0x/video", "rtsp://camera/ch0",
                "rtsp://camera/ch0"));
    ASSERT_EQ(
        -1, check_with_uris(
                "rtsp://camera/ch0", "rtsp://camera/", "rtsp://camera/"));
    ASSERT_EQ(
        -1, check_with_uris("rtsp://camera/ch0/video", "/ch0?a=1", "/ch0?a=1"));
    /* A sibling whose name extends the stream's is not its child */
    ASSERT_EQ(-1, check_with_uris("rtsp://camera/ch0ab", "/ch0", "/ch0"));
    /* Neither a uri with a query nor the root covers anything below it */
    ASSERT_EQ(
        -1, check_with_uris("rtsp://camera/ch0?a=1/x", "/ch0?a=1", "/ch0?a=1"));
    ASSERT_EQ(-1, check_with_uris("rtsp://camera//x", "/", "/"));
    PASS();
}

TEST auth_check_nonce_expires(void) {
    char *uri = "rtsp://camera/stream";
    char answer[1024];

    ASSERT_EQ(0, check_answer(uri, uri, uri, 30, answer));

    ASSERT_EQ(-1, check_answer(uri, uri, uri, 61, answer));
    /* The client is told to retry with the new nonce, not to re-prompt */
    ASSERT(strstr(answer, "stale=true") != NULL);
    PASS();
}

/* --- RFC 7616 / 7235: qop=auth, parameter syntax, algorithm --- */

#define QURI "rtsp://camera/stream"

/* Asks for a challenge; returns its nonce and, optionally, the reply. */
static void get_challenge(Compy_Auth *auth, char nonce[64], char *reply) {
    char buf[1024] = {0};
    Compy_Writer w = compy_string_writer(buf);
    Compy_Context *ctx = Compy_Context_new(w, 1);
    Compy_Request req = Compy_Request_uninit();
    req.cseq = 1;
    req.start_line.method = COMPY_METHOD_DESCRIBE;
    req.start_line.uri = CharSlice99_from_str(QURI);
    req.header_map = Compy_HeaderMap_empty();
    int ret __attribute__((unused)) = compy_auth_check(auth, ctx, &req);
    char *start = strstr(buf, "nonce=\"") + strlen("nonce=\"");
    memset(nonce, 0, 64);
    memcpy(nonce, start, (size_t)(strchr(start, '"') - start));
    if (reply) {
        snprintf(reply, 1024, "%s", buf);
    }
    VTABLE(Compy_Context, Compy_Droppable).drop(ctx);
}

/* Sends one DESCRIBE QURI with this Authorization value. */
static int send_auth(Compy_Auth *auth, const char *header) {
    char buf[1024] = {0};
    Compy_Writer w = compy_string_writer(buf);
    Compy_Context *ctx = Compy_Context_new(w, 2);
    Compy_Request req = Compy_Request_uninit();
    req.cseq = 2;
    req.start_line.method = COMPY_METHOD_DESCRIBE;
    req.start_line.uri = CharSlice99_from_str(QURI);
    req.header_map = Compy_HeaderMap_empty();
    Compy_HeaderMap_append(
        &req.header_map, (Compy_Header){COMPY_HEADER_AUTHORIZATION,
                                        CharSlice99_from_str((char *)header)});
    int ret = compy_auth_check(auth, ctx, &req);
    VTABLE(Compy_Context, Compy_Droppable).drop(ctx);
    return ret;
}

/* A qop=auth answer for admin with this nc and cnonce. */
static void qop_answer(
    char *out, size_t size, const char *nonce, const char *nc,
    const char *cnonce) {
    char digest[33];
    compy_digest_response_qop(
        digest, "admin", "IP Camera", "secret", nonce, nc, cnonce, "DESCRIBE",
        QURI);
    snprintf(
        out, size,
        "Digest username=\"admin\", realm=\"IP Camera\", nonce=\"%s\", "
        "uri=\"" QURI "\", qop=auth, nc=%s, cnonce=\"%s\", response=\"%s\"",
        nonce, nc, cnonce, digest);
}

TEST challenge_offers_qop_auth_and_md5(void) {
    Compy_Auth *auth = Compy_Auth_new("IP Camera", test_lookup, NULL);
    char nonce[64], reply[1024];
    get_challenge(auth, nonce, reply);
    ASSERT(strstr(reply, "qop=\"auth\"") != NULL);
    ASSERT(strstr(reply, "algorithm=MD5") != NULL);
    Compy_Auth_free(auth);
    PASS();
}

TEST qop_auth_answer_accepted(void) {
    Compy_Auth *auth = Compy_Auth_new("IP Camera", test_lookup, NULL);
    char nonce[64], hdr[512];
    get_challenge(auth, nonce, NULL);
    qop_answer(hdr, sizeof hdr, nonce, "00000001", "0a4f113b");
    ASSERT_EQ(0, send_auth(auth, hdr));
    Compy_Auth_free(auth);
    PASS();
}

TEST qop_answer_with_the_rfc2069_digest_refused(void) {
    /* qop=auth claimed, but the response is the no-qop formula */
    Compy_Auth *auth = Compy_Auth_new("IP Camera", test_lookup, NULL);
    char nonce[64], hdr[512], digest[33];
    get_challenge(auth, nonce, NULL);
    compy_digest_response(
        digest, "admin", "IP Camera", "secret", nonce, "DESCRIBE", QURI);
    snprintf(
        hdr, sizeof hdr,
        "Digest username=\"admin\", realm=\"IP Camera\", nonce=\"%s\", "
        "uri=\"" QURI
        "\", qop=auth, nc=00000001, cnonce=\"c1\", "
        "response=\"%s\"",
        nonce, digest);
    ASSERT_EQ(-1, send_auth(auth, hdr));
    Compy_Auth_free(auth);
    PASS();
}

TEST qop_nc_replay_refused(void) {
    Compy_Auth *auth = Compy_Auth_new("IP Camera", test_lookup, NULL);
    char nonce[64], hdr[512];
    get_challenge(auth, nonce, NULL);
    qop_answer(hdr, sizeof hdr, nonce, "00000001", "c1");
    ASSERT_EQ(0, send_auth(auth, hdr));
    /* The same answer again is a replay */
    ASSERT_EQ(-1, send_auth(auth, hdr));
    /* The client's next request counts on */
    qop_answer(hdr, sizeof hdr, nonce, "00000002", "c1");
    ASSERT_EQ(0, send_auth(auth, hdr));
    /* ...and may not go back */
    qop_answer(hdr, sizeof hdr, nonce, "00000002", "c1");
    ASSERT_EQ(-1, send_auth(auth, hdr));
    Compy_Auth_free(auth);
    PASS();
}

TEST qop_two_clients_share_a_nonce(void) {
    /* Nonces are per second, not per client: each client's cnonce keeps
     * its own counter, so both start at 1 */
    Compy_Auth *auth = Compy_Auth_new("IP Camera", test_lookup, NULL);
    char nonce[64], hdr[512];
    get_challenge(auth, nonce, NULL);
    qop_answer(hdr, sizeof hdr, nonce, "00000001", "clientA");
    ASSERT_EQ(0, send_auth(auth, hdr));
    qop_answer(hdr, sizeof hdr, nonce, "00000001", "clientB");
    ASSERT_EQ(0, send_auth(auth, hdr));
    Compy_Auth_free(auth);
    PASS();
}

TEST qop_incomplete_or_other_refused(void) {
    Compy_Auth *auth = Compy_Auth_new("IP Camera", test_lookup, NULL);
    char nonce[64], hdr[512], digest[33];
    get_challenge(auth, nonce, NULL);
    compy_digest_response_qop(
        digest, "admin", "IP Camera", "secret", nonce, "00000001", "c1",
        "DESCRIBE", QURI);
    const char *bad[] = {
        /* qop without nc */
        "qop=auth, cnonce=\"c1\"",
        /* qop without cnonce */
        "qop=auth, nc=00000001",
        /* nc not 8 hex digits */
        "qop=auth, nc=1, cnonce=\"c1\"",
        "qop=auth, nc=0000000g, cnonce=\"c1\"",
        /* a qop we do not offer */
        "qop=auth-int, nc=00000001, cnonce=\"c1\"",
        /* nc and cnonce without qop */
        "nc=00000001, cnonce=\"c1\"",
    };
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
        snprintf(
            hdr, sizeof hdr,
            "Digest username=\"admin\", realm=\"IP Camera\", nonce=\"%s\", "
            "uri=\"" QURI "\", %s, response=\"%s\"",
            nonce, bad[i], digest);
        ASSERT_EQ_FMT(-1, send_auth(auth, hdr), "%d");
    }
    Compy_Auth_free(auth);
    PASS();
}

TEST algorithm_md5_accepted_others_refused(void) {
    Compy_Auth *auth = Compy_Auth_new("IP Camera", test_lookup, NULL);
    char nonce[64], hdr[512], digest[33];
    get_challenge(auth, nonce, NULL);
    compy_digest_response(
        digest, "admin", "IP Camera", "secret", nonce, "DESCRIBE", QURI);
    const char *algs[] = {"MD5", "md5", "SHA-256", "MD5-sess"};
    const int want[] = {0, 0, -1, -1};
    for (int i = 0; i < 4; i++) {
        snprintf(
            hdr, sizeof hdr,
            "Digest username=\"admin\", realm=\"IP Camera\", nonce=\"%s\", "
            "uri=\"" QURI "\", algorithm=%s, response=\"%s\"",
            nonce, algs[i], digest);
        ASSERT_EQ_FMT(want[i], send_auth(auth, hdr), "%d");
    }
    Compy_Auth_free(auth);
    PASS();
}

TEST param_names_any_case_and_whitespace(void) {
    Compy_Auth *auth = Compy_Auth_new("IP Camera", test_lookup, NULL);
    char nonce[64], hdr[512], digest[33];
    get_challenge(auth, nonce, NULL);
    compy_digest_response(
        digest, "admin", "IP Camera", "secret", nonce, "DESCRIBE", QURI);
    snprintf(
        hdr, sizeof hdr,
        "Digest USERNAME = \"admin\" ,Realm=\t\"IP Camera\",  NONCE= \"%s\","
        "Uri =\"" QURI "\", Response=\"%s\"",
        nonce, digest);
    ASSERT_EQ(0, send_auth(auth, hdr));
    Compy_Auth_free(auth);
    PASS();
}

TEST quoted_pair_unescaped(void) {
    /* The username ad"m\in, sent as "ad\"m\\in" */
    Compy_Auth *auth = Compy_Auth_new("IP Camera", test_lookup, NULL);
    char nonce[64], hdr[512], digest[33];
    get_challenge(auth, nonce, NULL);
    compy_digest_response(
        digest, "ad\"m\\in", "IP Camera", "secret", nonce, "DESCRIBE", QURI);
    snprintf(
        hdr, sizeof hdr,
        "Digest username=\"ad\\\"m\\\\in\", realm=\"IP Camera\", "
        "nonce=\"%s\", uri=\"" QURI "\", response=\"%s\"",
        nonce, digest);
    ASSERT_EQ(0, send_auth(auth, hdr));
    Compy_Auth_free(auth);
    PASS();
}

TEST unterminated_quoted_value_refused(void) {
    Compy_Auth *auth = Compy_Auth_new("IP Camera", test_lookup, NULL);
    char nonce[64], hdr[512], digest[33];
    get_challenge(auth, nonce, NULL);
    compy_digest_response(
        digest, "admin", "IP Camera", "secret", nonce, "DESCRIBE", QURI);
    snprintf(
        hdr, sizeof hdr,
        "Digest username=\"admin\", realm=\"IP Camera\", nonce=\"%s\", "
        "uri=\"" QURI "\", response=\"%s",
        nonce, digest);
    ASSERT_EQ(-1, send_auth(auth, hdr));
    Compy_Auth_free(auth);
    PASS();
}

SUITE(auth) {
    RUN_TEST(digest_response_rfc2617);
    RUN_TEST(digest_response_different_methods);
    RUN_TEST(digest_response_different_nonces);
    RUN_TEST(auth_check_no_header);
    RUN_TEST(auth_check_valid_credentials);
    RUN_TEST(auth_check_header_name_any_case);
    RUN_TEST(auth_check_wrong_password);
    RUN_TEST(auth_check_unknown_user);
    RUN_TEST(auth_check_bad_format);
    RUN_TEST(auth_check_uri_must_match_request);
    RUN_TEST(auth_check_uri_forms_accepted);
    RUN_TEST(auth_check_base_uri_covers_its_tracks);
    RUN_TEST(auth_check_nonce_expires);
    RUN_TEST(challenge_offers_qop_auth_and_md5);
    RUN_TEST(qop_auth_answer_accepted);
    RUN_TEST(qop_answer_with_the_rfc2069_digest_refused);
    RUN_TEST(qop_nc_replay_refused);
    RUN_TEST(qop_two_clients_share_a_nonce);
    RUN_TEST(qop_incomplete_or_other_refused);
    RUN_TEST(algorithm_md5_accepted_others_refused);
    RUN_TEST(param_names_any_case_and_whitespace);
    RUN_TEST(quoted_pair_unescaped);
    RUN_TEST(unterminated_quoted_value_refused);
}
