/*
 * epdg_prestop.c — Kubernetes preStop hook of the ePDG pod.
 *
 * Invocation:
 *     epdg_prestop <api-port> <grace-seconds>
 *
 * Sends "POST /admin/drain" to the ePDG HTTP API on 127.0.0.1:<api-port>
 * and then sleeps <grace-seconds>, so the hook holds the pod open while the
 * UEs move to another pod. It replaces `sh -c "curl ...; sleep N"`: the
 * distroless image has neither a shell nor curl (ADR-0050).
 *
 * A failed request is reported on stderr and otherwise ignored, as the
 * `|| true` of the shell hook did: the sleep must happen either way, and a
 * non-zero exit of a preStop hook does not stop the termination.
 *
 * Build (static, the final image has only the libraries of the release):
 *   cc -O2 -Wall -Wextra -static -o epdg_prestop epdg_prestop.c
 */

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

/* Same limit as the `curl -m 5` of the shell hook. */
#define REQUEST_TIMEOUT_S 5

static int post_drain(int port)
{
    static const char fmt[] =
        "POST /admin/drain HTTP/1.1\r\n"
        "Host: 127.0.0.1:%d\r\n"
        "Content-Length: 0\r\n"
        "Connection: close\r\n"
        "\r\n";
    char buf[256];
    struct sockaddr_in addr;
    struct timeval tv = { .tv_sec = REQUEST_TIMEOUT_S, .tv_usec = 0 };
    int status = 0;
    int fd, len;
    ssize_t n;

    fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0)
        return -1;
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons((uint16_t)port);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0)
        goto fail;

    len = snprintf(buf, sizeof(buf), fmt, port);
    if (write(fd, buf, (size_t)len) != len)
        goto fail;

    /* The status line is enough: "HTTP/1.1 200 OK". */
    n = read(fd, buf, sizeof(buf) - 1);
    if (n <= 0)
        goto fail;
    buf[n] = '\0';
    if (sscanf(buf, "HTTP/%*s %d", &status) != 1 || status < 200 || status > 299) {
        errno = EPROTO;
        goto fail;
    }
    close(fd);
    return 0;

fail:
    close(fd);
    return -1;
}

int main(int argc, char **argv)
{
    int port, grace;

    if (argc != 3) {
        fprintf(stderr, "usage: %s <api-port> <grace-seconds>\n", argv[0]);
        return 2;
    }
    port = atoi(argv[1]);
    grace = atoi(argv[2]);
    if (port <= 0 || port > 65535 || grace < 0) {
        fprintf(stderr, "epdg_prestop: invalid port or grace period\n");
        return 2;
    }

    if (post_drain(port) < 0)
        fprintf(stderr, "epdg_prestop: POST /admin/drain on port %d failed: %s\n",
                port, strerror(errno));

    /* sleep() returns early on a signal; keep sleeping the rest. */
    for (unsigned int left = (unsigned int)grace; left > 0; )
        left = sleep(left);
    return 0;
}
