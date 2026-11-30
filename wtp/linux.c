#define _POSIX_C_SOURCE 200809L
#include "session.h"

#include <arpa/inet.h>
#include <errno.h>
#include <getopt.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include <mbedtls/error.h>
#include <mbedtls/net_sockets.h>
#include <mbedtls/oid.h>
#include <mbedtls/ssl.h>
#include <psa/crypto.h>
#include <psa/crypto_extra.h>

#if !defined(MBEDTLS_HAVE_TIME_DATE)
#error The WTP requires certificate validity date checks
#endif
#if !defined(MBEDTLS_SSL_DTLS_ANTI_REPLAY)
#error The WTP requires DTLS replay detection
#endif

enum { CONTROL_PORT = 5246, DATA_PORT = 5247, DTLS_MTU = 1200,
       HANDSHAKE_MS = 60000, SILENT_MS = 30000 };

struct endpoint {
    int fd;
    bool secure, signed_certificate, full_handshake;
    uint64_t timer_start;
    uint32_t intermediate, final;
    mbedtls_ssl_context tls;
};

struct host {
    struct endpoint channel[3];
    struct sockaddr_in target, peer;
    const char *ac_name;
    mbedtls_ssl_config config;
    mbedtls_x509_crt ca, cert;
    mbedtls_pk_context key;
};

static volatile sig_atomic_t stopping;

static void stop(int sig)
{
    (void)sig;
    stopping = 1;
}

static bool stopped(void *unused)
{
    (void)unused;
    return stopping != 0;
}

static uint64_t now_ms(void *unused)
{
    (void)unused;
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        perror("clock_gettime");
        exit(EXIT_FAILURE);
    }
    return (uint64_t)ts.tv_sec * 1000 + (unsigned)(ts.tv_nsec / 1000000);
}

static int wait_fd(int fd, short events, uint64_t deadline)
{
    struct pollfd p = { .fd = fd, .events = events };
    while (!stopping) {
        uint64_t now = now_ms(NULL);
        uint64_t left = now < deadline ? deadline - now : 0;
        int n = poll(&p, 1, left > INT_MAX ? INT_MAX : (int)left);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            return n;
        if (p.revents & (POLLNVAL | POLLERR | POLLHUP))
            return -1;
        return (p.revents & events) != 0;
    }
    return -1;
}

static void timer_set(void *ctx, uint32_t intermediate, uint32_t final)
{
    struct endpoint *ep = ctx;
    ep->timer_start = now_ms(NULL);
    ep->intermediate = intermediate;
    ep->final = final;
}

static int timer_get(void *ctx)
{
    struct endpoint *ep = ctx;
    if (!ep->final)
        return -1;
    uint64_t elapsed = now_ms(NULL) - ep->timer_start;
    if (elapsed >= ep->final)
        return 2;
    return elapsed >= ep->intermediate ? 1 : 0;
}

static int tls_error(const char *operation, int rc)
{
    char error[192];
    mbedtls_strerror(rc, error, sizeof(error));
    fprintf(stderr, "%s: %s (%d)\n", operation, error, rc);
    return -1;
}

/* Observe only locally generated epoch-zero records. With DTLS 1.2 a
 * successful full handshake proves client authentication only if we signed. */
static void record_client_auth(struct endpoint *ep, const uint8_t *p, size_t n)
{
    while (n >= 13) {
        size_t payload = cw_get16(p + 11);
        if (payload > n - 13)
            return;
        if (p[0] == MBEDTLS_SSL_MSG_HANDSHAKE && cw_get16(p + 3) == 0) {
            const uint8_t *h = p + 13;
            size_t left = payload;
            while (left >= 12) {
                size_t fragment = ((size_t)h[9] << 16) | cw_get16(h + 10);
                if (fragment > left - 12)
                    return;
                if (fragment && h[0] == MBEDTLS_SSL_HS_CLIENT_KEY_EXCHANGE)
                    ep->full_handshake = true;
                if (fragment && h[0] == MBEDTLS_SSL_HS_CERTIFICATE_VERIFY)
                    ep->signed_certificate = true;
                left -= 12 + fragment;
                h += 12 + fragment;
            }
        }
        n -= 13 + payload;
        p += 13 + payload;
    }
}

static int dtls_send(void *ctx, const uint8_t *buf, size_t len)
{
    struct endpoint *ep = ctx;
    uint8_t prefix[4] = {1, 0, 0, 0};
    struct iovec parts[] = {{prefix, sizeof(prefix)}, {(void *)buf, len}};
    struct msghdr message = {.msg_iov = parts, .msg_iovlen = 2};
    ssize_t n = sendmsg(ep->fd, &message, 0);
    if (n < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK))
        return MBEDTLS_ERR_SSL_WANT_WRITE;
    if (n != (ssize_t)(sizeof(prefix) + len))
        return MBEDTLS_ERR_NET_SEND_FAILED;
    record_client_auth(ep, buf, len);
    return (int)len;
}

static int dtls_recv(void *ctx, uint8_t *buf, size_t len)
{
    struct endpoint *ep = ctx;
    uint8_t prefix[4];
    struct iovec parts[] = {{prefix, sizeof(prefix)}, {buf, len}};
    struct msghdr message = {.msg_iov = parts, .msg_iovlen = 2};
    ssize_t n = recvmsg(ep->fd, &message, 0);
    if (n < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK))
        return MBEDTLS_ERR_SSL_WANT_READ;
    if (n < 0)
        return MBEDTLS_ERR_NET_RECV_FAILED;
    /* RFC 5415 §4.2 requires receivers to ignore the three reserved bytes. */
    if ((message.msg_flags & MSG_TRUNC) || n <= 4 || prefix[0] != 1)
        return MBEDTLS_ERR_SSL_WANT_READ;
    return (int)n - 4;
}

static bool has_role(const mbedtls_x509_crt *crt, const char *oid)
{
    size_t length = strlen(oid);
    for (const mbedtls_x509_sequence *s = &crt->ext_key_usage; s; s = s->next)
        if (s->buf.len == length && memcmp(s->buf.p, oid, length) == 0)
            return true;
    return false;
}

static int verify_ac(void *unused, mbedtls_x509_crt *crt, int depth, uint32_t *flags)
{
    (void)unused;
    if (depth == 0 && !has_role(crt, MBEDTLS_OID_KP "\x12"))
        *flags |= MBEDTLS_X509_BADCERT_EXT_KEY_USAGE;
    return 0;
}

static int setup_credentials(struct host *h, const char *ca, const char *cert,
                             const char *key)
{
    static const int suites[] = {
        MBEDTLS_TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
        MBEDTLS_TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, 0
    };
    int rc = mbedtls_x509_crt_parse_file(&h->ca, ca);
    if (rc == 0)
        rc = mbedtls_x509_crt_parse_file(&h->cert, cert);
    if (rc == 0)
        rc = mbedtls_pk_parse_keyfile(&h->key, key, NULL);
    if (rc == 0)
        rc = mbedtls_pk_check_pair(&h->cert.pk, &h->key);
    if (rc != 0)
        return tls_error("load CA, client certificate and matching key", rc);
    if (!has_role(&h->cert, MBEDTLS_OID_KP "\x13")) {
        fprintf(stderr, "client certificate lacks the CAPWAP WTP extended key usage\n");
        return -1;
    }
    rc = mbedtls_ssl_config_defaults(&h->config, MBEDTLS_SSL_IS_CLIENT,
                MBEDTLS_SSL_TRANSPORT_DATAGRAM, MBEDTLS_SSL_PRESET_DEFAULT);
    if (rc != 0)
        return tls_error("configure DTLS", rc);
    mbedtls_ssl_conf_min_tls_version(&h->config, MBEDTLS_SSL_VERSION_TLS1_2);
    mbedtls_ssl_conf_max_tls_version(&h->config, MBEDTLS_SSL_VERSION_TLS1_2);
    mbedtls_ssl_conf_ciphersuites(&h->config, suites);
    mbedtls_ssl_conf_dtls_anti_replay(&h->config, MBEDTLS_SSL_ANTI_REPLAY_ENABLED);
    mbedtls_ssl_conf_authmode(&h->config, MBEDTLS_SSL_VERIFY_REQUIRED);
    mbedtls_ssl_conf_ca_chain(&h->config, &h->ca, NULL);
    mbedtls_ssl_conf_verify(&h->config, verify_ac, NULL);
    rc = mbedtls_ssl_conf_own_cert(&h->config, &h->cert, &h->key);
    return rc == 0 ? 0 : tls_error("configure client credential", rc);
}

static int handshake(struct host *h, struct endpoint *ep, bool data)
{
    int rc = mbedtls_ssl_setup(&ep->tls, &h->config);
    if (rc == 0)
        rc = mbedtls_ssl_set_hostname(&ep->tls, h->ac_name);
    if (rc != 0)
        return tls_error("initialize DTLS endpoint", rc);
    mbedtls_ssl_set_timer_cb(&ep->tls, ep, timer_set, timer_get);
    mbedtls_ssl_set_bio(&ep->tls, ep, dtls_send, dtls_recv, NULL);
    mbedtls_ssl_set_mtu(&ep->tls, DTLS_MTU - 4);

    bool offered = false;
    if (data) {
        mbedtls_ssl_session prior;
        mbedtls_ssl_session_init(&prior);
        rc = mbedtls_ssl_get_session(&h->channel[CW_CONTROL].tls, &prior);
        if (rc == 0) {
            rc = mbedtls_ssl_set_session(&ep->tls, &prior);
            offered = rc == 0;
        }
        mbedtls_ssl_session_free(&prior);
        if (rc != 0 && rc != MBEDTLS_ERR_SSL_FEATURE_UNAVAILABLE)
            return tls_error("offer DTLS session resumption", rc);
    }
    uint64_t deadline = now_ms(NULL) + HANDSHAKE_MS;
    while (!stopping && now_ms(NULL) < deadline) {
        rc = mbedtls_ssl_handshake(&ep->tls);
        if (rc == 0) {
            if (mbedtls_ssl_get_verify_result(&ep->tls) != 0)
                return tls_error("verify AC", MBEDTLS_ERR_X509_CERT_VERIFY_FAILED);
            if (!ep->signed_certificate && !(offered && !ep->full_handshake)) {
                fprintf(stderr, "AC did not request client certificate authentication\n");
                return -1;
            }
            fprintf(stderr, "%s DTLS established using %s\n",
                    data ? "data" : "control", mbedtls_ssl_get_ciphersuite(&ep->tls));
            return 0;
        }
        if (rc != MBEDTLS_ERR_SSL_WANT_READ && rc != MBEDTLS_ERR_SSL_WANT_WRITE)
            return tls_error("DTLS handshake", rc);
        uint64_t wake = deadline;
        if (ep->final && ep->timer_start + ep->final < wake)
            wake = ep->timer_start + ep->final;
        if (wait_fd(ep->fd, rc == MBEDTLS_ERR_SSL_WANT_READ ? POLLIN : POLLOUT, wake) < 0)
            return -1;
    }
    return -1;
}

static int channel_open(void *ctx, enum cw_channel ch, bool secure)
{
    struct host *h = ctx;
    struct endpoint *ep = &h->channel[ch];
    if (ch == CW_CONTROL) {
        /* Keep the Discovery source port when upgrading to authenticated DTLS. */
        if (!secure || h->peer.sin_family != AF_INET)
            return -1;
        ep->fd = h->channel[CW_PROBE].fd;
        h->channel[CW_PROBE].fd = -1;
    } else {
        ep->fd = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    }
    if (ep->fd < 0)
        return -1;
    if (ch == CW_PROBE) {
        int enable = 1;
        return setsockopt(ep->fd, SOL_SOCKET, SO_BROADCAST, &enable, sizeof(enable));
    }
    struct sockaddr_in peer = h->peer;
    peer.sin_port = htons(ch == CW_CONTROL ? CONTROL_PORT : DATA_PORT);
    if (connect(ep->fd, (struct sockaddr *)&peer, sizeof(peer)) < 0)
        return -1;
    ep->secure = secure;
    return secure ? handshake(h, ep, ch == CW_DATA) : 0;
}

static int channel_send(void *ctx, enum cw_channel ch, const uint8_t *buf, size_t len)
{
    struct host *h = ctx;
    struct endpoint *ep = &h->channel[ch];
    uint64_t deadline = now_ms(NULL) + 3000;
    while (!stopping && now_ms(NULL) < deadline) {
        short event = POLLOUT;
        if (ep->secure) {
            int rc = mbedtls_ssl_write(&ep->tls, buf, len);
            if (rc == (int)len)
                return 0;
            if (rc != MBEDTLS_ERR_SSL_WANT_WRITE && rc != MBEDTLS_ERR_SSL_WANT_READ)
                return tls_error("DTLS write", rc);
            if (rc == MBEDTLS_ERR_SSL_WANT_READ)
                event = POLLIN;
        } else {
            struct sockaddr *dest = ch == CW_PROBE ? (struct sockaddr *)&h->target : NULL;
            ssize_t rc = sendto(ep->fd, buf, len, 0, dest, dest ? sizeof(h->target) : 0);
            if (rc == (ssize_t)len)
                return 0;
            if (rc >= 0 || (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR))
                return -1;
        }
        if (wait_fd(ep->fd, event, deadline) <= 0)
            return -1;
    }
    return -1;
}

static int channel_receive(void *ctx, enum cw_channel ch, uint8_t *buf,
                           size_t capacity, unsigned timeout_ms)
{
    struct host *h = ctx;
    struct endpoint *ep = &h->channel[ch];
    uint64_t deadline = now_ms(NULL) + timeout_ms;
    do {
        short event = POLLIN;
        if (ep->secure) {
            int rc = mbedtls_ssl_read(&ep->tls, buf, capacity);
            if (rc > 0)
                return mbedtls_ssl_get_bytes_avail(&ep->tls) ? -1 : rc;
            if (rc == MBEDTLS_ERR_SSL_WANT_WRITE)
                event = POLLOUT;
            else if (rc != MBEDTLS_ERR_SSL_WANT_READ)
                return -1;
            if (mbedtls_ssl_check_pending(&ep->tls))
                continue;
        } else {
            struct sockaddr_in from = {0};
            socklen_t from_len = sizeof(from);
            ssize_t rc = recvfrom(ep->fd, buf, capacity, MSG_TRUNC,
                                  (struct sockaddr *)&from, &from_len);
            if (rc < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)
                return -1;
            if (rc > 0 && (size_t)rc <= capacity) {
                if (ch != CW_PROBE)
                    return (int)rc;
                if (from.sin_family == AF_INET && from.sin_port == htons(CONTROL_PORT) &&
                    (h->target.sin_addr.s_addr == htonl(INADDR_BROADCAST) ||
                     h->target.sin_addr.s_addr == from.sin_addr.s_addr)) {
                    h->peer = from;
                    return (int)rc;
                }
            }
        }
        int ready = wait_fd(ep->fd, event, deadline);
        if (ready <= 0)
            return ready;
    } while (!stopping && now_ms(NULL) < deadline);
    return stopping ? -1 : 0;
}

static void channel_close(void *ctx)
{
    struct host *h = ctx;
    for (size_t i = 0; i < 3; i++) {
        struct endpoint *ep = &h->channel[i];
        if (ep->fd >= 0) {
            if (ep->secure && mbedtls_ssl_is_handshake_over(&ep->tls))
                (void)mbedtls_ssl_close_notify(&ep->tls);
            close(ep->fd);
        }
        mbedtls_ssl_free(&ep->tls);
        *ep = (struct endpoint){ .fd = -1 };
        mbedtls_ssl_init(&ep->tls);
    }
    memset(&h->peer, 0, sizeof(h->peer));
}

static int local_ip(void *ctx, uint8_t ip[4])
{
    struct host *h = ctx;
    struct sockaddr_in addr = {0};
    socklen_t size = sizeof(addr);
    if (getsockname(h->channel[CW_CONTROL].fd, (struct sockaddr *)&addr, &size) < 0)
        return -1;
    memcpy(ip, &addr.sin_addr, 4);
    return 0;
}

static int random_bytes(void *unused, uint8_t *buf, size_t size)
{
    (void)unused;
    return psa_generate_random(buf, size) == PSA_SUCCESS ? 0 : -1;
}

static void trace(void *unused, const char *state)
{
    (void)unused;
    fprintf(stderr, "WTP %s\n", state);
}

static bool ac_addr(const char *value, struct in_addr *out)
{
    if (inet_pton(AF_INET, value, out) != 1)
        return false;
    uint32_t addr = ntohl(out->s_addr);
    return addr != 0 && addr < 0xe0000000u;
}

static bool option_addr(const char *path, struct in_addr *out)
{
    FILE *fp = fopen(path, "r");
    if (!fp) {
        fprintf(stderr, "DHCP AC list %s: %s\n", path, strerror(errno));
        return false;
    }
    bool found = false;
    char *line = NULL;
    size_t capacity = 0;
    while (getline(&line, &capacity, fp) >= 0) {
        line[strcspn(line, "\r\n")] = 0;
        if (ac_addr(line, out)) {
            found = true;
            break;
        }
    }
    free(line);
    fclose(fp);
    return found;
}

static void usage(FILE *fp)
{
    fputs("Usage: capwap-wtp --ca FILE --cert FILE --key FILE --ac-name DNS-NAME\n"
          "                  --pen NUMBER --name NAME --serial SERIAL\n"
          "                  [--ac-ip IPv4 | --ac-option-file FILE]\n"
          "The option file contains one candidate AC IPv4 address per line.\n"
          "Without a discovery target the WTP broadcasts on the host IPv4 network.\n", fp);
}

int main(int argc, char **argv)
{
    struct host h = {0};
    struct cw_identity id = {.model = "linux-lab"};
    const char *ca = NULL, *cert = NULL, *key = NULL, *ip = NULL, *option_file = NULL;
    static const struct option options[] = {
        {"ca", required_argument, NULL, 'a'}, {"cert", required_argument, NULL, 'c'},
        {"key", required_argument, NULL, 'k'}, {"ac-name", required_argument, NULL, 'd'},
        {"pen", required_argument, NULL, 'p'}, {"name", required_argument, NULL, 'n'},
        {"serial", required_argument, NULL, 's'}, {"ac-ip", required_argument, NULL, 'i'},
        {"ac-option-file", required_argument, NULL, 'f'}, {"help", no_argument, NULL, 'h'},
        {0, 0, 0, 0}
    };
    int arg;
    while ((arg = getopt_long(argc, argv, "", options, NULL)) != -1) {
        switch (arg) {
        case 'a': ca = optarg; break;
        case 'c': cert = optarg; break;
        case 'k': key = optarg; break;
        case 'd': h.ac_name = optarg; break;
        case 'n': id.name = optarg; break;
        case 's': id.serial = optarg; break;
        case 'i': ip = optarg; break;
        case 'f': option_file = optarg; break;
        case 'p': {
            char *end;
            errno = 0;
            unsigned long value = strtoul(optarg, &end, 10);
            if (optarg[0] < '0' || optarg[0] > '9' || *end || errno ||
                value == 0 || value > UINT32_MAX) {
                fputs("--pen requires a nonzero 32-bit enterprise number\n", stderr);
                return 2;
            }
            id.enterprise = (uint32_t)value;
            break;
        }
        case 'h': usage(stdout); return 0;
        default: usage(stderr); return 2;
        }
    }
    if (optind != argc || !ca || !cert || !key || !h.ac_name || !*h.ac_name ||
        !id.name || !*id.name || strlen(id.name) > 64 ||
        !id.serial || !*id.serial || strlen(id.serial) > 64 || !id.enterprise ||
        (ip && option_file) || (ip && !ac_addr(ip, &h.target.sin_addr))) {
        usage(stderr);
        return 2;
    }
    struct sigaction action = {.sa_handler = stop};
    sigemptyset(&action.sa_mask);
    if (sigaction(SIGTERM, &action, NULL) || sigaction(SIGINT, &action, NULL))
        return 1;
    if (psa_crypto_init() != PSA_SUCCESS) {
        fputs("PSA Crypto initialization failed\n", stderr);
        return 1;
    }
    mbedtls_ssl_config_init(&h.config);
    mbedtls_x509_crt_init(&h.ca);
    mbedtls_x509_crt_init(&h.cert);
    mbedtls_pk_init(&h.key);
    for (size_t i = 0; i < 3; i++) {
        h.channel[i].fd = -1;
        mbedtls_ssl_init(&h.channel[i].tls);
    }
    int status = setup_credentials(&h, ca, cert, key);
    if (status == 0) {
        struct cw_io io = {
            .context = &h, .open = channel_open, .send = channel_send,
            .receive = channel_receive, .random = random_bytes, .local_ipv4 = local_ip,
            .now_ms = now_ms, .stopped = stopped, .close = channel_close, .state = trace
        };
        h.target.sin_family = AF_INET;
        h.target.sin_port = htons(CONTROL_PORT);
        while (!stopping) {
            if (ip)
                id.discovery_type = 1;
            else if (option_file && option_addr(option_file, &h.target.sin_addr))
                id.discovery_type = 2;
            else {
                id.discovery_type = 0;
                h.target.sin_addr.s_addr = htonl(INADDR_BROADCAST);
            }
            int rc = cw_run(&io, &id);
            if (rc == 0 || stopping)
                break;
            trace(NULL, "waiting 30s before discovery");
            (void)wait_fd(-1, 0, now_ms(NULL) + SILENT_MS);
        }
    }
    mbedtls_pk_free(&h.key);
    mbedtls_x509_crt_free(&h.cert);
    mbedtls_x509_crt_free(&h.ca);
    mbedtls_ssl_config_free(&h.config);
    mbedtls_psa_crypto_free();
    return status == 0 ? 0 : 1;
}
