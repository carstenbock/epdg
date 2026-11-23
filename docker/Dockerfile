# Three stages (ADR-0050):
#
#   build    compiles, runs the tests and assembles the release and the root
#            filesystem of the runtime image.
#   debug    the build stage as a runnable image, with a shell and the Alpine
#            tools. Tagged <version>-debug; for `kubectl debug` or as a
#            temporary replacement of the runtime image.
#   runtime  (default, last stage) FROM scratch: the release, the programs it
#            runs and their shared libraries. No shell, no package manager.
#
# The ENV defaults appear in both the debug and the runtime stage (a scratch
# stage inherits nothing). Keep the two blocks identical.

FROM erlang:26-alpine AS build

WORKDIR /app
COPY . .

RUN apk add --no-cache bash git build-base wget iproute2 nftables ethtool libcap lksctp-tools linux-headers \
  && adduser -D -u 1000 epdg-user \
  && wget -qO- https://github.com/erlang/rebar3/releases/download/3.23.0/rebar3 \
       | install -m 0755 /dev/stdin /usr/local/bin/rebar3 \
  && rebar3 clean \
  && rebar3 test \
  && rebar3 as prod release

# Compile the two helper programs, statically linked:
#  - epdg_tun_port: port program used by epdg_gtpu_forwarder to bridge the
#    shared TUN device (epdg0) to the GTP-U socket. A tiny stdio bridge; see
#    apps/epdg/c_src/epdg_tun_port.c for the protocol.
#  - epdg_prestop: the pod's preStop hook (drain request, then sleep); see
#    apps/epdg/c_src/epdg_prestop.c.
RUN for helper in epdg_tun_port epdg_prestop; do \
      cc -O2 -Wall -Wextra -static \
         -o /app/_build/prod/rel/epdg/bin/$helper \
         /app/apps/epdg/c_src/$helper.c || exit 1; \
    done

# Root filesystem of the runtime stage, and the same release path
# (/opt/epdg) in this stage for the debug image.
RUN ./scripts/make-rootfs.sh /app/_build/prod/rel/epdg "$(head -1 VERSION)" /rootfs \
  && ln -s /app/_build/prod/rel/epdg /opt/epdg


# ---------------------------------------------------------------------------
FROM build AS debug

# Diameter identity
ENV EPDG_ORIGIN_REALM="mnc001.mcc001.3gppnetwork.org"

# IKEv2
ENV EPDG_IKE_BIND_ADDR="0.0.0.0"
ENV EPDG_IKE_PORT="500"
ENV EPDG_IKE_NATT_PORT="4500"

# EAP method: aka or aka-prime
ENV EPDG_EAP_METHOD="aka-prime"

# IPsec XFRM offload: auto | none | inline | crypto
ENV EPDG_IPSEC_OFFLOAD="auto"
ENV EPDG_IPSEC_IFACE="eth0"

# GTP-C S2b
ENV EPDG_GTPC_BIND_ADDR="0.0.0.0"
ENV EPDG_GTPC_PORT="2123"
ENV PGW_ADDR=""
ENV PGW_PORT="2123"
# GTP-C dialect toward the PGW: "s2b" (default, Open5GS SMF) or
# "s5s8" (emulate collapsed MME+SGW toward a yate-UCN PGW).
ENV EPDG_GTPC_MODE="s2b"

# Diameter SWm toward AAA Server via DRA
ENV DRA_HOST="dra-diameter"
ENV DRA_PORT="3868"
ENV DRA_TRANSPORT="tcp"
ENV EPDG_DIAMETER_PORT="3868"

# PLMN
ENV MCC="001"
ENV MNC="01"

# HTTP API
ENV EPDG_API_PORT="8080"

RUN mkdir -p /data

EXPOSE 500/udp 4500/udp 3868 2123/udp 8080

# The relx start script: a distributed node (-sname epdg), so
# `/opt/epdg/bin/epdg remote_console` works in this image only.
CMD ["/opt/epdg/bin/epdg", "foreground"]

# ---------------------------------------------------------------------------
FROM scratch AS runtime

COPY --from=build /rootfs /

# Diameter identity
ENV EPDG_ORIGIN_REALM="mnc001.mcc001.3gppnetwork.org"

# IKEv2
ENV EPDG_IKE_BIND_ADDR="0.0.0.0"
ENV EPDG_IKE_PORT="500"
ENV EPDG_IKE_NATT_PORT="4500"

# EAP method: aka or aka-prime
ENV EPDG_EAP_METHOD="aka-prime"

# IPsec XFRM offload: auto | none | inline | crypto
ENV EPDG_IPSEC_OFFLOAD="auto"
ENV EPDG_IPSEC_IFACE="eth0"

# GTP-C S2b
ENV EPDG_GTPC_BIND_ADDR="0.0.0.0"
ENV EPDG_GTPC_PORT="2123"
ENV PGW_ADDR=""
ENV PGW_PORT="2123"
# GTP-C dialect toward the PGW: "s2b" (default, Open5GS SMF) or
# "s5s8" (emulate collapsed MME+SGW toward a yate-UCN PGW).
ENV EPDG_GTPC_MODE="s2b"

# Diameter SWm toward AAA Server via DRA
ENV DRA_HOST="dra-diameter"
ENV DRA_PORT="3868"
ENV DRA_TRANSPORT="tcp"
ENV EPDG_DIAMETER_PORT="3868"

# PLMN
ENV MCC="001"
ENV MNC="01"

# HTTP API
ENV EPDG_API_PORT="8080"

# Parts of the XFRM / TUN data plane are driven from Erlang by running `ip`
# and `nft` (epdg_exec). We need CAP_NET_ADMIN / CAP_NET_RAW to survive that
# exec. Two approaches were tried (at the time the commands still ran through
# `/bin/sh -c`):
#
#   (a) `setcap cap_net_admin,cap_net_raw=eip` on beam.smp + uid=1000.
#       File caps on beam give the beam those caps, but on execve() of
#       `/bin/sh` (no file caps, non-root uid) the kernel resets
#       P'(permitted) = (P(inh) & F(inh)) | (F(perm) & bset) = 0, so
#       the `ip` grandchild ends up with CapPrm=CapEff=0.
#   (b) `setcap =ep` on /sbin/ip itself. On this kernel / containerd /
#       overlayfs combination the `security.capability` xattr is
#       preserved by `getcap` but *not* honored at exec time for the
#       non-root user — the `ip` process still starts with CapPrm=0 and
#       `ip xfrm state add` returns `RTNETLINK answers: Operation not
#       permitted`.
#
# The robust path — and the standard pattern for telco pods that drive
# kernel IPsec — is to run the container as root (uid=0) with only
# NET_ADMIN / NET_RAW in the bounding set. For a root process execing a
# "capability-dumb" binary (no file caps xattr) the kernel treats
# F(permitted) as the bounding set, so every child `exec` keeps
# CapPrm=CapEff covering NET_ADMIN + NET_RAW — exactly what `ip xfrm`
# and `ip tuntap` need. The container is still unprivileged (everything
# outside those two caps is dropped via the pod securityContext).
# What the relx start script would export before it execs erlexec.
ENV ROOTDIR="/opt/epdg" \
    BINDIR="/opt/epdg/erts/bin" \
    EMU="beam" \
    PROGNAME="erl" \
    PATH="/usr/sbin:/usr/bin:/sbin:/bin" \
    ERL_INETRC="/etc/erl_inetrc"

WORKDIR /opt/epdg

EXPOSE 500/udp 4500/udp 3868 2123/udp 8080

# erlexec directly, with the arguments of `bin/epdg foreground`. Not taken
# over from the generated vm.args: `-sname` and `-setcookie`. A distributed
# node needs epmd, which erlexec starts through /bin/sh, and nothing in the
# ePDG uses Erlang distribution.
ENTRYPOINT ["/opt/epdg/erts/bin/erlexec", "-noinput", "+Bd", \
            "+C", "multi_time_warp", \
            "-boot", "/opt/epdg/releases/current/start", "-mode", "embedded", \
            "-boot_var", "SYSTEM_LIB_DIR", "/opt/epdg/lib", \
            "-config", "/opt/epdg/releases/current/sys.config"]
