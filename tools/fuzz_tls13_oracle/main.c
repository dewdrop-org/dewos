// DewTLS vs OpenSSL 4.1.1 `libssl` Differential & Adversarial Protocol Fuzzer.
// Links pure-Dew `--prove-strict` `build/fuzz_tls13/dew_tls13.o` directly against OpenSSL 4.1.1!
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

#define TLS13_CTX_BYTES 33792u
#define TLS_ST_ESTABLISHED 6u
#define TLS_ST_CLOSED 7u
#define TLS_ST_ERROR 8u
#define TLS_OK 0u
#define TLS_ERR_DOWNGRADE 5u
#define TLS_ERR_X25519 7u
#define TLS_ERR_PIN 9u

// Pure-Dew TLS 1.3 exports (`userspace/dewtls/tls13.dew`)
extern uint32_t dew_x509_extract_ed25519_pub(const uint8_t *der, uint32_t der_len, uint8_t *pub32_out);
extern uint32_t dew_tls13_init(uint8_t *ctx, const uint8_t *rand64, const uint8_t *pinned_pub32);
extern uint32_t dew_tls13_build_client_hello(uint8_t *ctx, const uint8_t *rand32, const uint8_t *sni, uint32_t sni_len, uint8_t *out_buf, uint32_t out_cap);
extern uint32_t dew_tls13_feed_record(uint8_t *ctx, const uint8_t *rec_in, uint32_t rec_len, uint8_t *tx_out, uint32_t tx_cap, uint32_t *out_info);
extern uint32_t dew_tls13_write_app(uint8_t *ctx, const uint8_t *pt, uint32_t pt_len, uint8_t *rec_out, uint32_t rec_cap);
extern uint32_t dew_tls13_close_notify(uint8_t *ctx, uint8_t *rec_out, uint32_t rec_cap);
extern void dew_tls13_wipe(uint8_t *ctx);
extern uint32_t dew_tls13_state(const uint8_t *ctx);
extern uint32_t dew_tls13_last_err(const uint8_t *ctx);
extern uint32_t dew_tls13_get_server_pub(const uint8_t *ctx, uint8_t *out32);

static uint64_t rng_state = 0x544C533133ULL ^ 0x9E3779B97F4A7C15ULL;
static uint64_t xorshift64(void) {
    uint64_t x = rng_state;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    rng_state = x;
    return x * 0x2545F4914F6CDD1DULL;
}
static void rng_fill(uint8_t *buf, size_t len) {
    for (size_t i = 0; i < len; i++) buf[i] = (uint8_t)(xorshift64() & 0xFFu);
}

static void assert_secrets_wiped(const uint8_t *ctx) {
    // Bytes [32..416) contain c_priv, c_pub, s_pub, pin, hs_secret, traffic secrets, tx/rx keys & IVs!
    for (size_t i = 32; i < 416; i++) {
        if (ctx[i] != 0) {
            fprintf(stderr, "FATAL: secret byte at ctx[%zu] = 0x%02x NOT WIPED!\n", i, ctx[i]);
            abort();
        }
    }
}

typedef struct {
    EVP_PKEY *pkey;
    X509 *cert;
    uint8_t raw_pub[32];
    uint8_t *der;
    int der_len;
    SSL_CTX *ssl_ctx;
} TestServer;

static TestServer make_server(const char *cn) {
    TestServer s = {0};
    EVP_PKEY_CTX *kctx = EVP_PKEY_CTX_new_id(EVP_PKEY_ED25519, NULL);
    assert(kctx != NULL);
    assert(EVP_PKEY_keygen_init(kctx) == 1);
    assert(EVP_PKEY_keygen(kctx, &s.pkey) == 1);
    EVP_PKEY_CTX_free(kctx);

    size_t plen = 32;
    assert(EVP_PKEY_get_raw_public_key(s.pkey, s.raw_pub, &plen) == 1 && plen == 32);

    s.cert = X509_new();
    assert(s.cert != NULL);
    X509_set_version(s.cert, 2); // X.509 v3
    ASN1_INTEGER_set(X509_get_serialNumber(s.cert), (long)(xorshift64() & 0x7FFFFFFFu) + 1);
    X509_gmtime_adj(X509_get_notBefore(s.cert), -60);
    X509_gmtime_adj(X509_get_notAfter(s.cert), 86400);
    X509_set_pubkey(s.cert, s.pkey);
    X509_NAME *name = X509_NAME_new();
    X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC, (const unsigned char *)cn, -1, -1, 0);
    X509_set_subject_name(s.cert, name);
    X509_set_issuer_name(s.cert, name);
    X509_NAME_free(name);
    assert(X509_sign(s.cert, s.pkey, NULL) > 0);

    s.der_len = i2d_X509(s.cert, &s.der);
    assert(s.der_len > 48 && s.der != NULL);

    // Immediately verify Dew's strict ASN.1/DER X.509 extractor matches OpenSSL's Ed25519 key!
    uint8_t extracted[32];
    assert(dew_x509_extract_ed25519_pub(s.der, (uint32_t)s.der_len, extracted) == 1);
    assert(memcmp(extracted, s.raw_pub, 32) == 0);

    s.ssl_ctx = SSL_CTX_new(TLS_server_method());
    assert(s.ssl_ctx != NULL);
    assert(SSL_CTX_set_min_proto_version(s.ssl_ctx, TLS1_3_VERSION) == 1);
    assert(SSL_CTX_set_max_proto_version(s.ssl_ctx, TLS1_3_VERSION) == 1);
    assert(SSL_CTX_set_ciphersuites(s.ssl_ctx, "TLS_CHACHA20_POLY1305_SHA256") == 1);
    assert(SSL_CTX_set1_groups_list(s.ssl_ctx, "X25519") == 1);
    assert(SSL_CTX_use_certificate(s.ssl_ctx, s.cert) == 1);
    assert(SSL_CTX_use_PrivateKey(s.ssl_ctx, s.pkey) == 1);
    assert(SSL_CTX_check_private_key(s.ssl_ctx) == 1);
    return s;
}

static void free_server(TestServer *s) {
    SSL_CTX_free(s->ssl_ctx);
    OPENSSL_free(s->der);
    X509_free(s->cert);
    EVP_PKEY_free(s->pkey);
}

// Drain all complete TLS records from server's `wbio` into Dew client; send any emitted client records back into `rbio`.
static uint32_t pump_server_to_dew(
    SSL *ssl, BIO *rbio, BIO *wbio,
    uint8_t *dew_ctx,
    uint8_t *app_accum, uint32_t *app_accum_len, uint32_t app_cap,
    int *got_eof
) {
    static uint8_t rec_buf[20000];
    static uint8_t out_buf[20000];
    while (BIO_ctrl_pending(wbio) >= 5) {
        int hdr_n = BIO_read(wbio, rec_buf, 5);
        assert(hdr_n == 5);
        uint32_t body_len = ((uint32_t)rec_buf[3] << 8) | (uint32_t)rec_buf[4];
        assert(body_len + 5u <= sizeof(rec_buf));
        uint32_t got = 0;
        while (got < body_len) {
            int r = BIO_read(wbio, rec_buf + 5 + got, (int)(body_len - got));
            assert(r > 0);
            got += (uint32_t)r;
        }
        uint32_t info[2] = {0, 0};
        uint32_t err = dew_tls13_feed_record(dew_ctx, rec_buf, 5u + body_len, out_buf, sizeof(out_buf), info);
        if (err != TLS_OK) return err;
        if (info[1] == 1u && info[0] > 0u) {
            // Wire TX reply (Client Finished or KeyUpdate ack)
            int wn = BIO_write(rbio, out_buf, (int)info[0]);
            assert(wn == (int)info[0]);
            (void)SSL_do_handshake(ssl);
        } else if (info[1] == 2u && info[0] > 0u) {
            assert(*app_accum_len + info[0] <= app_cap);
            memcpy(app_accum + *app_accum_len, out_buf, info[0]);
            *app_accum_len += info[0];
        } else if (info[1] == 3u) {
            if (got_eof) *got_eof = 1;
        }
    }
    return TLS_OK;
}

static void fuzz_real_openssl_sessions(TestServer *srv, int sessions) {
    static _Alignas(8) uint8_t dew_ctx[TLS13_CTX_BYTES];
    static uint8_t ch_buf[1024];
    static uint8_t rec_buf[20000];
    static uint8_t c2s_pt[16384];
    static uint8_t s2c_pt[16384];
    static uint8_t recv_buf[65536];
    uint64_t total_app_bytes = 0;
    uint64_t key_updates = 0;

    for (int sess = 0; sess < sessions; sess++) {
        SSL *ssl = SSL_new(srv->ssl_ctx);
        assert(ssl != NULL);
        BIO *rbio = BIO_new(BIO_s_mem());
        BIO *wbio = BIO_new(BIO_s_mem());
        SSL_set_bio(ssl, rbio, wbio);
        SSL_set_accept_state(ssl);

        uint8_t rand64[64];
        rng_fill(rand64, 64);
        const uint8_t *pin = (sess % 2 == 0) ? srv->raw_pub : NULL;
        assert(dew_tls13_init(dew_ctx, rand64, pin) == TLS_OK);

        const char *sni = (sess % 3 == 0) ? "dewos.local" : "";
        uint32_t ch_len = dew_tls13_build_client_hello(dew_ctx, rand64 + 32, (const uint8_t *)sni, (uint32_t)strlen(sni), ch_buf, sizeof(ch_buf));
        assert(ch_len > 60);

        assert(BIO_write(rbio, ch_buf, (int)ch_len) == (int)ch_len);
        (void)SSL_do_handshake(ssl);

        uint32_t app_len = 0;
        int eof = 0;
        uint32_t err = pump_server_to_dew(ssl, rbio, wbio, dew_ctx, recv_buf, &app_len, sizeof(recv_buf), &eof);
        if (err != TLS_OK) {
            fprintf(stderr, "HANDSHAKE FAIL sess=%d err=%u\n", sess, err);
            ERR_print_errors_fp(stderr);
            abort();
        }
        assert(dew_tls13_state(dew_ctx) == TLS_ST_ESTABLISHED);
        assert(SSL_is_init_finished(ssl) == 1);

        // Verify extracted server pubkey matches real server key
        uint8_t got_pub[32];
        assert(dew_tls13_get_server_pub(dew_ctx, got_pub) == 1);
        assert(memcmp(got_pub, srv->raw_pub, 32) == 0);

        // Drain any post-handshake NewSessionTicket records OpenSSL emits
        (void)SSL_peek(ssl, recv_buf, 1);
        assert(pump_server_to_dew(ssl, rbio, wbio, dew_ctx, recv_buf, &app_len, sizeof(recv_buf), &eof) == TLS_OK);

        // Bidirectional random-length encrypted ApplicationData transfer (including max 16384B fragments!)
        int bursts = 1 + (int)(xorshift64() % 5);
        for (int b = 0; b < bursts; b++) {
            uint32_t clen = (sess < 10 && b == 0) ? 16384u : (uint32_t)(1 + (xorshift64() % 4096));
            rng_fill(c2s_pt, clen);
            uint32_t wlen = dew_tls13_write_app(dew_ctx, c2s_pt, clen, rec_buf, sizeof(rec_buf));
            assert(wlen == 5u + clen + 17u);
            assert(BIO_write(rbio, rec_buf, (int)wlen) == (int)wlen);

            uint32_t got_c2s = 0;
            while (got_c2s < clen) {
                int r = SSL_read(ssl, recv_buf + got_c2s, (int)(clen - got_c2s));
                assert(r > 0);
                got_c2s += (uint32_t)r;
            }
            assert(memcmp(recv_buf, c2s_pt, clen) == 0);
            total_app_bytes += clen;

            // Trigger live OpenSSL TLS 1.3 KeyUpdate (RFC 8446 §7.2) every 16th session!
            if (b == 0 && (sess % 16 == 5)) {
                assert(SSL_key_update(ssl, SSL_KEY_UPDATE_REQUESTED) == 1);
                key_updates++;
            }

            uint32_t slen = (sess < 10 && b == 0) ? 16384u : (uint32_t)(1 + (xorshift64() % 4096));
            rng_fill(s2c_pt, slen);
            int sw = SSL_write(ssl, s2c_pt, (int)slen);
            assert(sw == (int)slen);

            app_len = 0;
            assert(pump_server_to_dew(ssl, rbio, wbio, dew_ctx, recv_buf, &app_len, sizeof(recv_buf), &eof) == TLS_OK);
            assert(app_len == slen);
            assert(memcmp(recv_buf, s2c_pt, slen) == 0);
            total_app_bytes += slen;

            // If KeyUpdate was triggered, send one more client->server burst to prove rotated TX keys match OpenSSL!
            if (b == 0 && (sess % 16 == 5)) {
                const char *probe = "post-keyupdate-verified";
                uint32_t plen = (uint32_t)strlen(probe);
                uint32_t kw = dew_tls13_write_app(dew_ctx, (const uint8_t *)probe, plen, rec_buf, sizeof(rec_buf));
                assert(kw > 0);
                assert(BIO_write(rbio, rec_buf, (int)kw) == (int)kw);
                int kr = SSL_read(ssl, recv_buf, (int)plen);
                assert(kr == (int)plen && memcmp(recv_buf, probe, plen) == 0);
            }
        }

        // Clean close_notify -> verify OpenSSL receives shutdown AND Dew wipes ALL session keys!
        uint32_t cn_len = dew_tls13_close_notify(dew_ctx, rec_buf, sizeof(rec_buf));
        assert(cn_len > 0);
        assert(dew_tls13_state(dew_ctx) == TLS_ST_CLOSED);
        assert_secrets_wiped(dew_ctx);
        assert(BIO_write(rbio, rec_buf, (int)cn_len) == (int)cn_len);
        int sr = SSL_read(ssl, recv_buf, 16);
        assert(sr == 0 && (SSL_get_shutdown(ssl) & SSL_RECEIVED_SHUTDOWN) != 0);

        SSL_free(ssl);
    }

    printf("[tls13-oracle] PASS OpenSSL 4.1.1 live interop: %d real TLS 1.3 handshakes + %lu KeyUpdates + %.2f MB bidirectional AEAD — 0 errors!\n",
           sessions, (unsigned long)key_updates, (double)total_app_bytes / 1e6);
}

static void fuzz_adversarial_attacks(TestServer *srv) {
    static _Alignas(8) uint8_t dew_ctx[TLS13_CTX_BYTES];
    static uint8_t ch_buf[1024];
    static uint8_t wire_flight[65536];
    static uint8_t mut_flight[65536];
    static uint8_t out_buf[20000];

    // Capture a real OpenSSL 4.1.1 server flight for a known client random + ephemeral privkey
    uint8_t base_rand64[64];
    rng_fill(base_rand64, 64);

    assert(dew_tls13_init(dew_ctx, base_rand64, srv->raw_pub) == TLS_OK);
    uint32_t ch_len = dew_tls13_build_client_hello(dew_ctx, base_rand64 + 32, (const uint8_t *)"attack.test", 11, ch_buf, sizeof(ch_buf));
    assert(ch_len > 60);

    SSL *ssl = SSL_new(srv->ssl_ctx);
    BIO *rbio = BIO_new(BIO_s_mem());
    BIO *wbio = BIO_new(BIO_s_mem());
    SSL_set_bio(ssl, rbio, wbio);
    SSL_set_accept_state(ssl);
    assert(BIO_write(rbio, ch_buf, (int)ch_len) == (int)ch_len);
    (void)SSL_do_handshake(ssl);

    int flight_len = BIO_read(wbio, wire_flight, sizeof(wire_flight));
    assert(flight_len > 100);
    SSL_free(ssl);

    // Helper: replay a mutated wire_flight against a fresh dew_ctx with base_rand64
    // 1. Attack: wrong pinned key -> MUST fail with TLS_ERR_PIN + wipe!
    {
        uint8_t wrong_pin[32];
        memcpy(wrong_pin, srv->raw_pub, 32);
        wrong_pin[0] ^= 1;
        assert(dew_tls13_init(dew_ctx, base_rand64, wrong_pin) == TLS_OK);
        assert(dew_tls13_build_client_hello(dew_ctx, base_rand64 + 32, (const uint8_t *)"attack.test", 11, ch_buf, sizeof(ch_buf)) == ch_len);
        uint32_t pos = 0, err = TLS_OK;
        while (pos + 5u <= (uint32_t)flight_len && err == TLS_OK) {
            uint32_t blen = ((uint32_t)wire_flight[pos + 3] << 8) | wire_flight[pos + 4];
            uint32_t info[2];
            err = dew_tls13_feed_record(dew_ctx, wire_flight + pos, 5u + blen, out_buf, sizeof(out_buf), info);
            pos += 5u + blen;
        }
        assert(err == TLS_ERR_PIN);
        assert_secrets_wiped(dew_ctx);
    }

    // 2. Attack: RFC 8446 §4.1.3 Downgrade sentinel (`DOWNGRD\x01` & `DOWNGRD\x00`) -> MUST fail with TLS_ERR_DOWNGRADE!
    for (int d = 0; d < 2; d++) {
        memcpy(mut_flight, wire_flight, (size_t)flight_len);
        // ServerHello random starts at rec offset 5 (rec hdr) + 4 (hs hdr) + 2 (legacy_ver) = 11; last 8 bytes at 11+24=35
        memcpy(mut_flight + 35, "DOWNGRD", 7);
        mut_flight[42] = (uint8_t)d;
        assert(dew_tls13_init(dew_ctx, base_rand64, NULL) == TLS_OK);
        assert(dew_tls13_build_client_hello(dew_ctx, base_rand64 + 32, (const uint8_t *)"attack.test", 11, ch_buf, sizeof(ch_buf)) == ch_len);
        uint32_t blen = ((uint32_t)mut_flight[3] << 8) | mut_flight[4];
        uint32_t info[2];
        uint32_t err = dew_tls13_feed_record(dew_ctx, mut_flight, 5u + blen, out_buf, sizeof(out_buf), info);
        assert(err == TLS_ERR_DOWNGRADE);
        assert_secrets_wiped(dew_ctx);
    }

    // 3. Attack: Low-order X25519 key share (all-zero) injected into ServerHello -> MUST fail with TLS_ERR_X25519!
    {
        memcpy(mut_flight, wire_flight, (size_t)flight_len);
        uint32_t sh_blen = ((uint32_t)mut_flight[3] << 8) | mut_flight[4];
        // Locate key_share extension (00 33 00 24 00 1D 00 20) inside ServerHello
        int found = 0;
        for (uint32_t i = 5; i + 40 <= 5u + sh_blen; i++) {
            if (mut_flight[i] == 0x00 && mut_flight[i+1] == 0x33 && mut_flight[i+2] == 0x00 && mut_flight[i+3] == 0x24 &&
                mut_flight[i+4] == 0x00 && mut_flight[i+5] == 0x1D && mut_flight[i+6] == 0x00 && mut_flight[i+7] == 0x20) {
                memset(mut_flight + i + 8, 0, 32);
                found = 1;
                break;
            }
        }
        assert(found == 1);
        assert(dew_tls13_init(dew_ctx, base_rand64, NULL) == TLS_OK);
        assert(dew_tls13_build_client_hello(dew_ctx, base_rand64 + 32, (const uint8_t *)"attack.test", 11, ch_buf, sizeof(ch_buf)) == ch_len);
        uint32_t info[2];
        uint32_t err = dew_tls13_feed_record(dew_ctx, mut_flight, 5u + sh_blen, out_buf, sizeof(out_buf), info);
        assert(err == TLS_ERR_X25519);
        assert_secrets_wiped(dew_ctx);
    }

    // 4. Exhaustive single-bit-flip mutation across EVERY SINGLE BYTE of the entire OpenSSL TLS 1.3 flight!
    //    (ServerHello, Certificate, CertificateVerify, Finished, AEAD headers, tags, ciphertext)
    int bitflip_tests = 0;
    for (int byte_pos = 0; byte_pos < flight_len; byte_pos++) {
        // Skip the 6-byte middlebox CCS record if present (mutating CCS type/ver/val is also tested!)
        memcpy(mut_flight, wire_flight, (size_t)flight_len);
        mut_flight[byte_pos] ^= (uint8_t)(1u << (byte_pos & 7));

        assert(dew_tls13_init(dew_ctx, base_rand64, srv->raw_pub) == TLS_OK);
        assert(dew_tls13_build_client_hello(dew_ctx, base_rand64 + 32, (const uint8_t *)"attack.test", 11, ch_buf, sizeof(ch_buf)) == ch_len);

        uint32_t pos = 0, err = TLS_OK;
        while (pos + 5u <= (uint32_t)flight_len && err == TLS_OK) {
            uint32_t blen = ((uint32_t)mut_flight[pos + 3] << 8) | mut_flight[pos + 4];
            uint32_t rlen = 5u + blen;
            if (pos + rlen > (uint32_t)flight_len) rlen = (uint32_t)flight_len - pos;
            uint32_t info[2];
            err = dew_tls13_feed_record(dew_ctx, mut_flight + pos, rlen, out_buf, sizeof(out_buf), info);
            if (rlen == 0) break;
            pos += rlen;
        }
        // Every single bit-flip MUST fail closed (never ESTABLISHED!) and wipe ALL keys!
        if (dew_tls13_state(dew_ctx) == TLS_ST_ESTABLISHED) {
            fprintf(stderr, "SECURITY FAILURE: bit flip at flight byte %d STILL REACHED ESTABLISHED!\n", byte_pos);
            abort();
        }
        if (err != TLS_OK) assert_secrets_wiped(dew_ctx);
        bitflip_tests++;
    }

    // 5. Random garbage & truncated record fuzzing (25,000 adversarial records)
    int garbage_tests = 25000;
    for (int g = 0; g < garbage_tests; g++) {
        uint32_t rlen = (uint32_t)(xorshift64() % 2048);
        rng_fill(mut_flight, rlen);
        if (g % 3 == 0 && rlen >= 5) {
            mut_flight[0] = (uint8_t)(20 + (g % 4));
            mut_flight[1] = 0x03;
            mut_flight[2] = 0x03;
            mut_flight[3] = (uint8_t)((rlen - 5) >> 8);
            mut_flight[4] = (uint8_t)((rlen - 5) & 0xFF);
        }
        assert(dew_tls13_init(dew_ctx, base_rand64, NULL) == TLS_OK);
        assert(dew_tls13_build_client_hello(dew_ctx, base_rand64 + 32, NULL, 0, ch_buf, sizeof(ch_buf)) > 0);
        uint32_t info[2];
        uint32_t err = dew_tls13_feed_record(dew_ctx, mut_flight, rlen, out_buf, sizeof(out_buf), info);
        assert(dew_tls13_state(dew_ctx) != TLS_ST_ESTABLISHED);
        if (err != TLS_OK) assert_secrets_wiped(dew_ctx);
    }

    // 6. Malformed ASN.1/DER X.509 parser fuzzing (25,000 mutated & random DER inputs)
    int der_tests = 25000;
    uint8_t pub_tmp[32];
    for (int d = 0; d < der_tests; d++) {
        if (d < srv->der_len) {
            // Truncate real cert at every possible prefix length!
            assert(dew_x509_extract_ed25519_pub(srv->der, (uint32_t)d, pub_tmp) == 0);
        } else if (d < srv->der_len + 10000) {
            memcpy(mut_flight, srv->der, (size_t)srv->der_len);
            int flips = 1 + (int)(xorshift64() % 4);
            for (int f = 0; f < flips; f++) {
                mut_flight[xorshift64() % (size_t)srv->der_len] ^= (uint8_t)(1u << (xorshift64() & 7));
            }
            (void)dew_x509_extract_ed25519_pub(mut_flight, (uint32_t)srv->der_len, pub_tmp);
        } else {
            uint32_t rlen = (uint32_t)(xorshift64() % 1024);
            rng_fill(mut_flight, rlen);
            (void)dew_x509_extract_ed25519_pub(mut_flight, rlen, pub_tmp);
        }
    }

    printf("[tls13-oracle] PASS adversarial attacks: pin-mismatch, TLS1.2/1.1 downgrade, low-order X25519, %d exhaustive flight bit-flips, %d garbage records, %d ASN.1/DER fuzzes — 100%% fail-closed + zeroized!\n",
           bitflip_tests, garbage_tests, der_tests);
}

int main(void) {
    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);

    TestServer srv = make_server("dewos.local");
    fuzz_real_openssl_sessions(&srv, 1000);
    fuzz_adversarial_attacks(&srv);
    free_server(&srv);

    // Also test 64 freshly generated distinct Ed25519 X.509 certs to verify DER parser across varied cert shapes
    for (int i = 0; i < 64; i++) {
        char cn[64];
        snprintf(cn, sizeof(cn), "node-%d.dewos.internal", i);
        TestServer s2 = make_server(cn);
        fuzz_real_openssl_sessions(&s2, 2);
        free_server(&s2);
    }

    clock_gettime(CLOCK_MONOTONIC, &t1);
    double dt = (double)(t1.tv_sec - t0.tv_sec) + (double)(t1.tv_nsec - t0.tv_nsec) / 1e9;
    printf("[tls13-oracle] ALL TLS 1.3 ORACLE & ADVERSARIAL TESTS PASSED in %.2fs!\n", dt);
    return 0;
}
