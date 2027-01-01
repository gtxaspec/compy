#include <compy/context.h>
#include <compy/transport.h>
#include <compy/util.h>
#include <compy/writer.h>

#include <inttypes.h>
#include <stdint.h>
#include <string.h>

#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <greatest.h>

TEST parse_transport_config(void) {
    Compy_TransportConfig config;
    memset(&config, '\0', sizeof config);

    int ret = compy_parse_transport(
        &config,
        CharSlice99_from_str(
            "RTP/AVP/UDP;unicast;client_port=3056-3057;interleaved=4-5"));
    ASSERT_EQ(0, ret);
    ASSERT_EQ(Compy_LowerTransport_UDP, config.lower);
    ASSERT(config.unicast);
    ASSERT(!config.multicast);

    match(config.interleaved) {
        of(Compy_ChannelPair_Some, val) {
            ASSERT_EQ(4, val->rtp_channel);
            ASSERT_EQ(5, val->rtcp_channel);
        }
        otherwise FAIL();
    }

    match(config.client_port) {
        of(Compy_PortPair_Some, val) {
            ASSERT_EQ(3056, val->rtp_port);
            ASSERT_EQ(3057, val->rtcp_port);
        }
        otherwise FAIL();
    }

    PASS();
}

TEST parse_transport_minimal(void) {
    Compy_TransportConfig config;
    memset(&config, '\0', sizeof config);

#define CHECK_REST                                                             \
    do {                                                                       \
        ASSERT(!config.unicast);                                               \
        ASSERT(!config.multicast);                                             \
        ASSERT(MATCHES(config.interleaved, Compy_ChannelPair_None));           \
        ASSERT(MATCHES(config.client_port, Compy_PortPair_None));              \
    } while (0)

    int ret = compy_parse_transport(&config, CharSlice99_from_str("RTP/AVP"));
    ASSERT_EQ(0, ret);
    ASSERT_EQ(Compy_LowerTransport_UDP, config.lower);
    CHECK_REST;

    ret = compy_parse_transport(&config, CharSlice99_from_str("RTP/AVP/TCP"));
    ASSERT_EQ(0, ret);
    ASSERT_EQ(Compy_LowerTransport_TCP, config.lower);
    CHECK_REST;

    ret = compy_parse_transport(&config, CharSlice99_from_str("RTP/AVP/UDP"));
    ASSERT_EQ(0, ret);
    ASSERT_EQ(Compy_LowerTransport_UDP, config.lower);
    CHECK_REST;

#undef CHECK_REST

    PASS();
}

TEST parse_transport_trailing_semicolon(void) {
    Compy_TransportConfig config;
    memset(&config, '\0', sizeof config);

    int ret = compy_parse_transport(
        &config,
        CharSlice99_from_str(
            "RTP/AVP/UDP;unicast;client_port=3056-3057;interleaved=4-5;"));
    ASSERT_EQ(0, ret);
    ASSERT_EQ(Compy_LowerTransport_UDP, config.lower);
    ASSERT(config.unicast);
    ASSERT(!config.multicast);

    match(config.interleaved) {
        of(Compy_ChannelPair_Some, val) {
            ASSERT_EQ(4, val->rtp_channel);
            ASSERT_EQ(5, val->rtcp_channel);
        }
        otherwise FAIL();
    }

    match(config.client_port) {
        of(Compy_PortPair_Some, val) {
            ASSERT_EQ(3056, val->rtp_port);
            ASSERT_EQ(3057, val->rtcp_port);
        }
        otherwise FAIL();
    }

    PASS();
}

TEST interleaved_header(void) {
    uint8_t channel_id = 123;
    uint16_t payload_len = 54321;

    const uint32_t binary =
        compy_interleaved_header(channel_id, htons(payload_len));

    ASSERT_MEM_EQ(((uint8_t[]){'$', 123, 0xd4, 0x31}), &binary, sizeof binary);

    PASS();
}

TEST parse_interleaved_header(void) {
    const uint8_t data[] = {'$', 42, 0b00110000, 0b00111001};
    uint8_t channel_id = 0;
    uint16_t payload_len = 0;

    compy_parse_interleaved_header(data, &channel_id, &payload_len);

    ASSERT_EQ_FMT(42, channel_id, "%" PRIu8);
    ASSERT_EQ_FMT(12345, payload_len, "%" PRIu16);

    PASS();
}

TEST parse_transport_server_port(void) {
    Compy_TransportConfig config;
    memset(&config, '\0', sizeof config);

    int ret = compy_parse_transport(
        &config,
        CharSlice99_from_str("RTP/AVP/UDP;unicast;client_port=3056-3057;"
                             "server_port=6256-6257"));
    ASSERT_EQ(0, ret);

    match(config.server_port) {
        of(Compy_PortPair_Some, val) {
            ASSERT_EQ(6256, val->rtp_port);
            ASSERT_EQ(6257, val->rtcp_port);
        }
        otherwise FAIL();
    }

    PASS();
}

TEST parse_transport_no_server_port(void) {
    Compy_TransportConfig config;
    memset(&config, '\0', sizeof config);

    int ret = compy_parse_transport(
        &config,
        CharSlice99_from_str("RTP/AVP/UDP;unicast;client_port=3056-3057"));
    ASSERT_EQ(0, ret);

    ASSERT(MATCHES(config.server_port, Compy_PortPair_None));

    PASS();
}

TEST require_has_tag_present(void) {
    Compy_HeaderMap map = Compy_HeaderMap_empty();
    Compy_HeaderMap_append(
        &map, (Compy_Header){
                  COMPY_HEADER_REQUIRE,
                  CharSlice99_from_str("www.onvif.org/ver20/backchannel")});

    ASSERT(compy_require_has_tag(&map, COMPY_REQUIRE_ONVIF_BACKCHANNEL));
    PASS();
}

TEST require_has_tag_missing(void) {
    Compy_HeaderMap map = Compy_HeaderMap_empty();

    ASSERT_FALSE(compy_require_has_tag(&map, COMPY_REQUIRE_ONVIF_BACKCHANNEL));
    PASS();
}

TEST require_has_tag_in_list(void) {
    Compy_HeaderMap map = Compy_HeaderMap_empty();
    Compy_HeaderMap_append(
        &map,
        (Compy_Header){
            COMPY_HEADER_REQUIRE,
            CharSlice99_from_str(
                "some.other.feature, www.onvif.org/ver20/backchannel , tail")});

    /* Membership across a comma-separated list, whitespace tolerated. */
    ASSERT(compy_require_has_tag(&map, COMPY_REQUIRE_ONVIF_BACKCHANNEL));
    ASSERT(compy_require_has_tag(
        &map, CharSlice99_from_str("some.other.feature")));
    ASSERT(compy_require_has_tag(&map, CharSlice99_from_str("tail")));
    /* A tag that is only a prefix of a listed one must not match. */
    ASSERT_FALSE(compy_require_has_tag(&map, CharSlice99_from_str("some")));
    ASSERT_FALSE(
        compy_require_has_tag(&map, CharSlice99_from_str("missing.tag")));
    PASS();
}

TEST require_has_tag_wrong(void) {
    Compy_HeaderMap map = Compy_HeaderMap_empty();
    Compy_HeaderMap_append(
        &map, (Compy_Header){COMPY_HEADER_REQUIRE,
                             CharSlice99_from_str("some.other.feature")});

    ASSERT_FALSE(compy_require_has_tag(&map, COMPY_REQUIRE_ONVIF_BACKCHANNEL));
    PASS();
}

TEST respond_option_not_supported(void) {
    char buf[512] = {0};
    Compy_Writer w = compy_string_writer(buf);
    Compy_Context *ctx = Compy_Context_new(w, 1);

    compy_respond_option_not_supported(
        ctx, CharSlice99_from_str("www.example.org/feature"));

    ASSERT(strstr(buf, "551") != NULL);
    ASSERT(strstr(buf, "Unsupported") != NULL);
    ASSERT(strstr(buf, "www.example.org/feature") != NULL);

    VTABLE(Compy_Context, Compy_Droppable).drop(ctx);
    PASS();
}

TEST recv_dgram_socket_binds(void) {
    int fd = compy_recv_dgram_socket(AF_INET, 0); /* port 0 = ephemeral */
    ASSERT(fd >= 0);

    /* Verify it's bound */
    struct sockaddr_in addr;
    socklen_t len = sizeof addr;
    ASSERT_EQ(0, getsockname(fd, (struct sockaddr *)&addr, &len));
    ASSERT(ntohs(addr.sin_port) > 0);

    close(fd);
    PASS();
}

/* RFC 2326 12.39: a single interleaved channel or client port means RTP
 * there and RTCP on the next one */
TEST parse_transport_single_values(void) {
    Compy_TransportConfig config;
    memset(&config, 0xAA, sizeof config);
    ASSERT_EQ(
        0, compy_parse_transport(
               &config,
               CharSlice99_from_str("RTP/AVP/TCP;unicast;interleaved=5")));
    match(config.interleaved) {
        of(Compy_ChannelPair_Some, val) {
            ASSERT_EQ(5, val->rtp_channel);
            ASSERT_EQ(6, val->rtcp_channel);
        }
        otherwise FAIL();
    }

    memset(&config, 0xAA, sizeof config);
    ASSERT_EQ(
        0, compy_parse_transport(
               &config,
               CharSlice99_from_str("RTP/AVP/UDP;unicast;client_port=5000")));
    match(config.client_port) {
        of(Compy_PortPair_Some, val) {
            ASSERT_EQ(5000, val->rtp_port);
            ASSERT_EQ(5001, val->rtcp_port);
        }
        otherwise FAIL();
    }

    /* no next channel or port to put RTCP on */
    ASSERT_EQ(
        -1, compy_parse_transport(
                &config,
                CharSlice99_from_str("RTP/AVP/TCP;unicast;interleaved=255")));
    ASSERT_EQ(
        -1, compy_parse_transport(
                &config,
                CharSlice99_from_str("RTP/AVP/UDP;unicast;client_port=65535")));
    PASS();
}

SUITE(util) {
    RUN_TEST(parse_transport_config);
    RUN_TEST(parse_transport_single_values);
    RUN_TEST(parse_transport_minimal);
    RUN_TEST(parse_transport_trailing_semicolon);
    RUN_TEST(interleaved_header);
    RUN_TEST(parse_interleaved_header);
    RUN_TEST(parse_transport_server_port);
    RUN_TEST(parse_transport_no_server_port);
    RUN_TEST(require_has_tag_present);
    RUN_TEST(require_has_tag_missing);
    RUN_TEST(require_has_tag_in_list);
    RUN_TEST(require_has_tag_wrong);
    RUN_TEST(respond_option_not_supported);
    RUN_TEST(recv_dgram_socket_binds);
}
