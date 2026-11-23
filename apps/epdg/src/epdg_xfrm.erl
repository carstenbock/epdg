%%%-------------------------------------------------------------------
%%% @doc Linux XFRM interface for kernel IPsec SA/SP management.
%%% Two backends: netlink (epdg_xfrm_nl, the default, no process spawn)
%%% and `ip xfrm' commands (EPDG_XFRM_BACKEND=ip, the previous behaviour,
%%% kept for comparison and as a fallback when NETLINK_XFRM is not
%%% available to the process).
%%% Supports hardware offload detection (NIC inline / Intel QAT).
%%% @end
%%%-------------------------------------------------------------------
-module(epdg_xfrm).

-behaviour(gen_server).

-export([start_link/0,
         create_sa/1, delete_sa/1, flush_sa_endpoint/1,
         create_policy/1, delete_policy/1,
         get_offload_mode/0, flush_all/0,
         list_sas/1, list_policies/1]).
-export([init/1, handle_call/3, handle_cast/2, handle_info/2,
         terminate/2, code_change/3]).
%% Pure `ip xfrm ... list` output parsers, exported for the EUnit suite
%% (epdg_xfrm_list_tests) and for callers that capture the output
%% themselves.
-export([parse_state_list/1, parse_policy_list/1]).
-ifdef(TEST).
%% The dump filters themselves, so the EUnit suites (epdg_xfrm_list_tests,
%% epdg_xfrm_scope_tests) can measure what they let through to the parsers.
-export([own_policy_dump/1, reduce_state_dump/1]).
-endif.

-define(SERVER, ?MODULE).

-record(state, {
    offload_mode :: none | inline | crypto,
    iface        :: string(),
    backend      :: netlink | ip,
    %% Static policy mode: the {if_id, family} pairs whose inbound and
    %% forward wildcard policies are in the kernel (see ensure_static/3).
    static = #{} :: #{{non_neg_integer(), inet | inet6} => true}
}).

%%====================================================================
%% API
%%====================================================================

start_link() ->
    gen_server:start_link({local, ?SERVER}, ?MODULE, [], []).

-spec create_sa(map()) -> ok | {error, term()}.
create_sa(Params) ->
    gen_server:call(?SERVER, {create_sa, Params}).

-spec delete_sa(map()) -> ok | {error, term()}.
delete_sa(Params) ->
    gen_server:call(?SERVER, {delete_sa, Params}).

%% Delete ALL ESP SAs matching a (src,dst) endpoint pair, regardless of
%% SPI. Used to make Child SA installation idempotent per UE outer
%% endpoint (see install_child_sas/10 in epdg_ue_fsm).
-spec flush_sa_endpoint(map()) -> ok | {error, term()}.
flush_sa_endpoint(Params) ->
    gen_server:call(?SERVER, {flush_sa_endpoint, Params}).

-spec create_policy(map()) -> ok | {error, term()}.
create_policy(Params) ->
    gen_server:call(?SERVER, {create_policy, Params}).

-spec delete_policy(map()) -> ok | {error, term()}.
delete_policy(Params) ->
    gen_server:call(?SERVER, {delete_policy, Params}).

-spec get_offload_mode() -> none | inline | crypto.
get_offload_mode() ->
    gen_server:call(?SERVER, get_offload_mode).

-spec flush_all() -> ok.
flush_all() ->
    gen_server:call(?SERVER, flush_all).

%% Inventory of the kernel's ESP SAs that have LocalIP as an OUTER
%% endpoint: one map per SA with the outer endpoints, SPI and reqid. Used
%% by epdg_xfrm_reconciler to find orphaned states (no live UE FSM claims
%% the SPI) and by the session restore path to decide adopt-vs-reinstall
%% after a pod restart.
%%
%% Never dump the whole SAD: on a hostNetwork node the ePDG shares the
%% kernel with the IMS IPsec gateway, whose SAs outnumber ours by orders of
%% magnitude. An unscoped `ip xfrm state list' read into the BEAM as an
%% Erlang string (16 bytes per character) OOM-killed the ePDG in a loop
%% once the gateway held ~39,000 SAs. `src'/`dst' are sent to the kernel as
%% XFRMA_ADDRESS_FILTER, so foreign SAs are not even copied to user space.
%%
%% Runs in the calling process, not in the gen_server: a dump must never
%% stall SA/policy installation for attaching UEs. Callers tolerate the
%% resulting races (reconciler: grace period + claim-first ordering;
%% restore: runs before the IKE listener is up).
-spec list_sas(inet:ip_address()) ->
          [#{src := inet:ip_address(), dst := inet:ip_address(),
             spi := non_neg_integer(), reqid := non_neg_integer()}].
list_sas(LocalIP) ->
    case backend() of
        netlink -> epdg_xfrm_nl:list_sas(LocalIP);
        ip ->
            lists:usort(lists:append(
                [parse_state_list(state_dump(Key, LocalIP)) || Key <- ["src", "dst"]]))
    end.

%% Inventory of the XFRM policies whose first template has LocalIP as an
%% outer endpoint: selector src/dst (CIDR strings, exactly as `ip xfrm
%% policy' prints them so delete_policy/1 round-trips), direction, and the
%% first template's outer endpoints + reqid.
%%
%% The kernel has no dump filter for policies and iproute2 cannot select by
%% template, so the whole dump is read as one binary (one byte per
%% character) and only the matching blocks are turned into strings for the
%% parser. Memory and CPU of the dump itself still grow with the host's SPD.
%% Like list_sas/1 this runs in the calling process.
-spec list_policies(inet:ip_address()) ->
          [#{src := string(), dst := string(),
             dir := in | out | fwd,
             tmpl_src := inet:ip_address() | undefined,
             tmpl_dst := inet:ip_address() | undefined,
             reqid := non_neg_integer()}].
list_policies(LocalIP) ->
    case backend() of
        netlink -> epdg_xfrm_nl:list_policies(LocalIP);
        ip      -> parse_policy_list(own_policy_dump(LocalIP))
    end.

%%====================================================================
%% gen_server callbacks
%%====================================================================

init([]) ->
    Iface = epdg_config:get(ipsec_iface, "eth0"),
    OffloadCfg = epdg_config:get(ipsec_offload, "auto"),

    Mode = case OffloadCfg of
        "auto"   -> detect_hw_offload(Iface);
        "none"   -> none;
        "inline" -> inline;
        "crypto" -> crypto;
        _        -> none
    end,

    Backend = case epdg_config:get(xfrm_backend, "netlink") of
        "ip" -> ip;
        _ ->
            case epdg_xfrm_nl:available() of
                true  -> netlink;
                false ->
                    logger:warning("XFRM: NETLINK_XFRM not available to this process "
                                   "(NET_ADMIN?), falling back to ip commands"),
                    ip
            end
    end,
    %% list_sas/1 and list_policies/1 run in the calling process.
    application:set_env(epdg, xfrm_backend_effective, Backend),
    logger:info("XFRM: backend=~p offload_mode=~p iface=~s", [Backend, Mode, Iface]),
    {ok, #state{offload_mode = Mode, iface = Iface, backend = Backend}}.

%% The backend chosen at start, for the functions that run outside the server.
backend() ->
    case application:get_env(epdg, xfrm_backend_effective) of
        {ok, B} -> B;
        undefined ->
            case epdg_config:get(xfrm_backend, "netlink") of
                "ip" -> ip;
                _    -> netlink
            end
    end.

%% Each of these runs an `ip xfrm` command. They are executed in a process of
%% their own and answered with gen_server:reply/2: inside this server the
%% five commands of every attach (and of every detach) of all UEs ran one
%% after the other, which capped the ePDG at a few dozen attaches per second.
%% A UE's FSM still issues its own commands in order, since it waits for each
%% reply.
handle_call({create_sa, Params}, From, State) ->
    async_reply(From, fun() -> do_create_sa(Params, State) end),
    {noreply, State};
handle_call({delete_sa, Params}, From, #state{backend = B} = State) ->
    async_reply(From, fun() -> do_delete_sa(B, Params) end),
    {noreply, State};
handle_call({flush_sa_endpoint, Params}, From, #state{backend = B} = State) ->
    async_reply(From, fun() -> do_flush_sa_endpoint(B, Params) end),
    {noreply, State};
%% Inbound and forward policies: in static mode a UE needs none of its own,
%% only the interface's wildcard pair for its address family, installed on
%% first use. That install runs in this process on purpose: it happens twice
%% per interface and must not race with itself.
handle_call({create_policy, #{direction := Dir} = Params}, From,
            #state{backend = B} = State) when Dir =/= out ->
    case static_mode() of
        true ->
            {Reply, State2} = ensure_static(B, Params, State),
            {reply, Reply, State2};
        false ->
            async_reply(From, fun() -> do_create_policy(B, Params) end),
            {noreply, State}
    end;
handle_call({create_policy, Params}, From, #state{backend = B} = State) ->
    async_reply(From, fun() -> do_create_policy(B, Params) end),
    {noreply, State};
handle_call({delete_policy, #{direction := Dir} = Params}, From,
            #state{backend = B} = State) when Dir =/= out ->
    %% A UE has no inbound or forward policy of its own in static mode, so
    %% its FSM's delete is a no-op. The reconciler (`force`) and the
    %% other-scope clean-up after a mode change (`other_mode`) delete
    %% per-UE policies a previous incarnation left behind, and those must
    %% reach the kernel in static mode too.
    Forced = maps:get(force, Params, false) orelse maps:get(other_mode, Params, false),
    case static_mode() andalso not Forced of
        true ->
            {reply, ok, State};
        false ->
            Params1 = maps:remove(force, Params),
            async_reply(From, fun() -> do_delete_policy(B, Params1) end),
            {noreply, State}
    end;
handle_call({delete_policy, Params}, From, #state{backend = B} = State) ->
    async_reply(From, fun() -> do_delete_policy(B, Params) end),
    {noreply, State};
handle_call(get_offload_mode, _From, #state{offload_mode = M} = State) ->
    {reply, M, State};
handle_call(flush_all, _From, #state{backend = netlink} = State) ->
    epdg_xfrm_nl:flush_all(),
    {reply, ok, State#state{static = #{}}};
handle_call(flush_all, _From, State) ->
    _ = epdg_exec:cmd("ip xfrm state flush"),
    _ = epdg_exec:cmd("ip xfrm policy flush"),
    {reply, ok, State#state{static = #{}}};
handle_call(_Req, _From, State) ->
    {reply, {error, unknown}, State}.

handle_cast(_Msg, State) -> {noreply, State}.

async_reply(From, Fun) ->
    _ = spawn(fun() ->
                  Result = try Fun()
                           catch Class:Reason ->
                               logger:warning("XFRM command failed: ~p:~p", [Class, Reason]),
                               {error, {Class, Reason}}
                           end,
                  gen_server:reply(From, Result)
              end),
    ok.
handle_info(_Info, State) -> {noreply, State}.
terminate(_Reason, _State) -> ok.
code_change(_OldVsn, State, _Extra) -> {ok, State}.

%%====================================================================
%% SA management
%%====================================================================

do_create_sa(Params, #state{backend = netlink, offload_mode = Offload, iface = Iface}) ->
    case epdg_xfrm_nl:create_sa(Params, Offload, Iface, xfrm_if()) of
        ok ->
            epdg_metrics:inc(xfrm_sa_created_total),
            epdg_metrics:gauge_inc(xfrm_sa_active),
            ok;
        E -> E
    end;
do_create_sa(#{spi := SPI, src_ip := Src, dst_ip := Dst,
               enc_alg := EncAlg, enc_key := EncKey} = Params,
             #state{offload_mode = Offload, iface = Iface}) ->
    %% Algorithm names like `cbc(aes)` and `hmac(sha256)` contain `(` / `)`.
    %% The command is run without a shell (epdg_exec:cmd/1 splits it at
    %% blanks only), so they reach `ip xfrm` verbatim and must NOT be quoted:
    %% a quote would become part of the algorithm name.
    %% Use `auth-trunc` with the explicit truncation length mandated by
    %% the IKEv2 integrity transform. `ip xfrm ... auth ALGO KEY` defaults
    %% to a hard-coded 96-bit ICV for every algorithm, which is correct
    %% for `hmac(sha1)` but WRONG for the SHA-2 family:
    %%   AUTH_HMAC_SHA2_256_128 (RFC 4868) wants 128-bit ICV
    %%   AUTH_HMAC_SHA2_384_192                   192-bit ICV
    %%   AUTH_HMAC_SHA2_512_256                   256-bit ICV
    %% With a wrong ICV length the kernel drops every inbound ESP packet
    %% (`XfrmInStateProtoError`) and produces outbound ESP the UE cannot
    %% authenticate — IKE succeeds, data plane silently breaks.
    AuthPart = case maps:find(auth_alg, Params) of
        {ok, none} -> "";
        {ok, AuthAlg} ->
            AuthKey  = maps:get(auth_key, Params, <<>>),
            TruncLen = auth_trunc_bits(AuthAlg),
            io_lib:format(" auth-trunc ~s 0x~s ~B",
                          [auth_alg_str(AuthAlg), bin2hex(AuthKey), TruncLen]);
        error -> ""
    end,

    %% NAT-T encapsulation (RFC 3948): when the peer is behind a NAT
    %% (detected during IKE_SA_INIT via NAT_DETECTION_*_IP payloads)
    %% ESP packets ride inside UDP/4500. Pass nat_t=true with the UE's
    %% outer UDP source port (the NAT-mapped port) + local UDP port
    %% (4500 unless customised).
    EncapPart = case maps:get(nat_t, Params, false) of
        true ->
            %% `ip xfrm ... encap espinudp <sport> <dport> <oaddr>` maps
            %% positionally to the SA's encap_sport / encap_dport. The
            %% kernel builds the *outbound* UDP header from
            %% encap_sport → encap_dport (esp_output); on input it
            %% de-encapsulates purely by SPI, so the inbound ordering is
            %% cosmetic. The ports MUST therefore follow the SA direction:
            %%   outbound (ePDG → UE): src = our 4500, dst = UE NAT port
            %%   inbound  (UE → ePDG): src = UE NAT port, dst = our 4500
            %% A single fixed ordering for both directions emitted downlink
            %% ESP from the wrong source port to the wrong UE port, which a
            %% port-translating NAT then dropped.
            LocalPort = maps:get(local_udp_port, Params, 4500),
            PeerPort  = maps:get(peer_udp_port,  Params, 4500),
            PeerOuter = maps:get(peer_outer_ip,  Params, Src),
            {Sport, Dport} = case maps:get(sa_dir, Params, in) of
                out -> {LocalPort, PeerPort};
                _   -> {PeerPort, LocalPort}
            end,
            io_lib:format(" encap espinudp ~B ~B ~s",
                          [Sport, Dport, ip_str(PeerOuter)]);
        false -> ""
    end,

    %% reqid binds this SA to its UE-specific XFRM policy template. With
    %% multiple UEs behind one public IP (CGNAT / a shared home router)
    %% the outer (src,dst) tuple is identical, so a reqid-0 wildcard let
    %% the kernel resolve a co-NAT'd UE's outbound SA for the wrong UE. A
    %% unique per-UE reqid keeps each UE's policy bound to its own SA pair
    %% (same model strongSwan / Open5GS use for multi-UE-behind-NAT).
    ReqidPart = case maps:get(reqid, Params, 0) of
        R when is_integer(R), R > 0 -> io_lib:format(" reqid ~B", [R]);
        _ -> ""
    end,

    %% ESN (RFC 4304, negotiated via the IKEv2 ESN transform): set the
    %% XFRM_STATE_ESN flag so the kernel runs 64-bit extended sequence
    %% numbers. iproute2 requires a non-zero replay window together with
    %% the esn flag (it is carried in XFRMA_REPLAY_ESN_VAL); without ESN
    %% we keep the kernel's default replay handling untouched.
    EsnPart = case maps:get(esn, Params, false) of
        true  -> " flag esn replay-window 128";
        false -> ""
    end,

    %% `flag af-unspec' leaves the SA's selector family unset. Without it
    %% the kernel pins x->sel.family to the SA's own family (the OUTER
    %% addresses, IPv4 here) in xfrm_state_construct/1, and every inner
    %% IPv6 packet the SA decrypts is then rejected by xfrm_policy_ok/5
    %% with XfrmInStateMismatch. One SA pair has to carry both families
    %% for an IPv4v6 PDN; family selection belongs to the per-/64 policies,
    %% not the SA. strongSwan sets the same flag unconditionally.
    Cmd = io_lib:format(
        "ip xfrm state add src ~s dst ~s proto esp spi 0x~.16B~s~s "
        "enc ~s 0x~s~s~s mode tunnel flag af-unspec~s",
        [ip_str(Src), ip_str(Dst), SPI, ReqidPart, EsnPart,
         enc_alg_str(EncAlg), bin2hex(EncKey), AuthPart, EncapPart,
         if_id_part(xfrm_if())]),

    %% Per-UE mark for the source check (KI-58), inbound SAs only.
    MarkPart = case Params of
        #{set_mark := M, set_mark_mask := Mask} when is_integer(M) ->
            io_lib:format(" output-mark 0x~.16B mask 0x~.16B", [M, Mask]);
        _ -> ""
    end,

    OffloadPart = case Offload of
        inline -> io_lib:format(" offload packet dev ~s", [Iface]);
        crypto -> io_lib:format(" offload crypto dev ~s", [Iface]);
        none   -> ""
    end,

    case run_cmd(lists:flatten([Cmd, MarkPart, OffloadPart])) of
        ok ->
            epdg_metrics:inc(xfrm_sa_created_total),
            epdg_metrics:gauge_inc(xfrm_sa_active),
            ok;
        E -> E
    end;

do_create_sa(_, _) ->
    {error, invalid_params}.

%% The SA counters move only when the kernel removed an SA. Every attach first
%% deletes the UE's previous SAs by SPI (re-dial handling), and most of those
%% deletes find nothing; counting them drove `xfrm_sa_active' negative (KI-59).
do_delete_sa(netlink, Params) ->
    R = epdg_xfrm_nl:delete_sa(Params),
    count_sa_delete(R),
    case R of {error, invalid_params} = E -> E; _ -> ok end;
do_delete_sa(ip, Params) ->
    do_delete_sa(Params).

do_delete_sa(#{spi := SPI, src_ip := Src, dst_ip := Dst}) ->
    Cmd = io_lib:format(
        "ip xfrm state delete src ~s dst ~s proto esp spi 0x~.16B",
        [ip_str(Src), ip_str(Dst), SPI]),
    count_sa_delete(run_cmd(lists:flatten(Cmd))),
    ok;
do_delete_sa(#{spi := SPI}) ->
    %% `deleteall' prints nothing whether or not an SA matched, so this rare
    %% path (outer addresses lost) leaves the counters alone.
    Cmd = io_lib:format("ip xfrm state deleteall spi 0x~.16B", [SPI]),
    _ = run_cmd(lists:flatten(Cmd)),
    ok;
do_delete_sa(_) ->
    {error, invalid_params}.

count_sa_delete(ok) ->
    epdg_metrics:inc(xfrm_sa_deleted_total),
    epdg_metrics:gauge_dec(xfrm_sa_active);
count_sa_delete(_) ->
    ok.

%% Purge every ESP SA for a (src,dst) endpoint pair. `ip xfrm state
%% deleteall` filters by the supplied selectors (here src/dst/proto),
%% so this removes any stale SAs left over from a UE IKE_AUTH retransmit
%% or a re-dial whose previous FSM did not tear down cleanly — without
%% needing to know their (random responder) SPIs.
do_flush_sa_endpoint(netlink, Params) ->
    case epdg_xfrm_nl:flush_sa_endpoint(Params) of
        {error, invalid_params} = E -> E;
        _ -> ok
    end;
do_flush_sa_endpoint(ip, Params) ->
    do_flush_sa_endpoint(Params).

do_flush_sa_endpoint(#{src_ip := Src, dst_ip := Dst}) ->
    Cmd = io_lib:format(
        "ip xfrm state deleteall src ~s dst ~s proto esp",
        [ip_str(Src), ip_str(Dst)]),
    _ = run_cmd(lists:flatten(Cmd)),
    ok;
do_flush_sa_endpoint(_) ->
    {error, invalid_params}.

%%====================================================================
%% Policy management
%%====================================================================

%% Priority: left at the kernel default (0) on purpose. On a node shared with
%% the IMS IPsec gateway (hostNetwork) the kernel applies one policy per
%% packet, and these per-UE policies overlap with the gateway's per-port IMS
%% policies (OpenSIPS proto_ipsec, priority 1024). Ahead of them (0), P-CSCF
%% replies to a co-located VoWiFi UE enter the SWu tunnel without the IMS ESP
%% layer. Behind them (2048, tried in 0.0.88/0.0.89) the reply is protected,
%% but the UE's protected requests are dropped instead: they arrive with the
%% tunnel SA in their secpath, the gateway's inbound policy wins and its
%% single transport-mode template rejects that (XfrmInTmplMismatch). A
%% priority cannot fix both directions; what does is taking these policies
%% out of the shared table ("XFRM interface scoping" below).
do_create_policy(netlink, #{dst := Dst, direction := Dir} = Params) ->
    If = xfrm_if(),
    case epdg_xfrm_nl:create_policy(Params, If) of
        ok -> maybe_local_route(netlink, replace, Dir, Dst, If);
        E  -> E
    end;
do_create_policy(netlink, _) ->
    {error, invalid_params};
do_create_policy(ip, Params) ->
    do_create_policy(Params).

do_create_policy(#{src := Src, dst := Dst, direction := Dir,
                   tmpl_src := TSrc, tmpl_dst := TDst} = Params) ->
    %% `update` (create-or-replace), not `add` (create-exclusive): a UE
    %% that re-dials onto the SAME inner IP must REBIND its policy to the
    %% new Child SA's reqid. `add` returned EEXIST ("File exists") and
    %% silently kept the stale template pointing at the old, now-deleted
    %% reqid, which black-holed the downlink. The reqid pins the template
    %% to this UE's SA pair (see do_create_sa/2).
    Reqid = maps:get(reqid, Params, 0),
    If = xfrm_if(),
    Cmd = io_lib:format(
        "ip xfrm policy update src ~s dst ~s dir ~s~s "
        "tmpl src ~s dst ~s proto esp reqid ~B mode tunnel",
        [Src, Dst, dir_str(Dir), if_id_part(If),
         ip_str(TSrc), ip_str(TDst), Reqid]),
    case run_cmd(lists:flatten(Cmd)) of
        ok -> maybe_local_route(ip, replace, Dir, Dst, If);
        E  -> E
    end;
do_create_policy(_) ->
    {error, invalid_params}.

do_delete_policy(netlink, #{dst := Dst, direction := Dir} = Params) ->
    OtherMode = maps:get(other_mode, Params, false),
    If = case OtherMode of
        false -> xfrm_if();
        true  -> other_mode_if()
    end,
    _ = maybe_local_route(netlink, del, Dir, Dst, If),
    case epdg_xfrm_nl:delete_policy(Params, If) of
        ok -> ok;
        Error when OtherMode -> Error;
        Error ->
            %% see the ip variant below: a policy of the other scope
            case do_delete_policy(netlink, Params#{other_mode => true}) of
                ok -> ok;
                _  -> Error
            end
    end;
do_delete_policy(netlink, _) ->
    {error, invalid_params};
do_delete_policy(ip, Params) ->
    do_delete_policy(Params).

do_delete_policy(#{src := Src, dst := Dst, direction := Dir} = Params) ->
    OtherMode = maps:get(other_mode, Params, false),
    If = case OtherMode of
        false -> xfrm_if();
        true  -> other_mode_if()
    end,
    Cmd = io_lib:format(
        "ip xfrm policy delete src ~s dst ~s dir ~s~s",
        [Src, Dst, dir_str(Dir), if_id_part(If)]),
    _ = maybe_local_route(ip, del, Dir, Dst, If),
    case run_cmd(lists:flatten(Cmd)) of
        ok ->
            ok;
        Error when OtherMode ->
            Error;
        Error ->
            %% Not in our scope: it may be one a previous incarnation left
            %% in the other (found by the reconciler as an orphan, which
            %% knows selectors, not scopes). Left alone it keeps capturing
            %% that UE address's traffic.
            case do_delete_policy(Params#{other_mode => true}) of
                ok -> ok;
                _  -> Error
            end
    end;
do_delete_policy(_) ->
    {error, invalid_params}.

%%====================================================================
%% XFRM interface scoping
%%====================================================================
%%
%% Without an if_id our per-UE policies ("UE inner address <-> any") live
%% in the node's global policy table. The kernel applies exactly one policy
%% to a packet, so on a hostNetwork node shared with the IMS IPsec gateway
%% they compete with the gateway's per-port IMS policies (TS 33.203):
%% whichever ranks first, one direction of a co-located UE's protected SIP
%% breaks (replies leave without the IMS ESP layer, or requests fail the
%% gateway's inbound template check).
%%
%% With an if_id, a policy only applies to traffic routed through the XFRM
%% interface of that id, and inbound to traffic that came out of an SA of
%% that id. The gateway's policies then see exactly what they would see
%% without an ePDG on the node, and the two ESP layers nest: the IMS
%% transform runs on the packet first, the route into the interface adds
%% the tunnel.

%% The interface of this instance, #{id, name, local_table}, or undefined
%% when the forwarder could not set one up (or it is switched off).
xfrm_if() ->
    case epdg_config:get(xfrm_if, undefined) of
        #{id := Id} = If when is_integer(Id), Id > 0 -> If;
        _ -> undefined
    end.

%% What the other mode would have used: the instance's interface when we
%% run without one, none when we run with it. Only for removing policies a
%% previous incarnation installed before the mode changed.
other_mode_if() ->
    case xfrm_if() of
        undefined -> epdg_config:get(xfrm_if_params, undefined);
        _         -> undefined
    end.

if_id_part(#{id := Id}) -> io_lib:format(" if_id ~B", [Id]);
if_id_part(_)           -> "".

%%====================================================================
%% Static policy mode (EPDG_XFRM_POLICY_MODE=static, default from 0.0.102)
%%====================================================================
%%
%% Every XFRM policy insert and every FIB route insert flushes the node's
%% IPv4 route cache (xfrm_policy_insert and fib_table_insert both call
%% rt_genid_bump_ipv4), and an inbound ESP packet that was routed just
%% before such a flush is dropped in xfrm_input (XfrmInError) when its
%% cached route is released under it. With one policy triple and one host
%% route per UE an attach caused four flushes; measured on Helsinki, those
%% drops were the SIP retransmissions and failed attaches that stopped the
%% VoWiFi load tests between 25,000 and 58,000 UEs (KI-53).
%%
%% In static mode the inbound and forward directions use one wildcard
%% policy per interface and address family (selector any -> any, tunnel
%% template with unspecified addresses and reqid 0: for the inbound check
%% the kernel treats unset template addresses as "any", so the pair covers
%% every SA of the interface), installed the first time a UE of that
%% family attaches. The outbound policy stays per UE, because an outbound
%% tunnel template is resolved by its addresses. The per-UE host route is
%% not installed either: the node's own traffic to a UE is routed like any
%% other downlink, through the PGW-U's TUN and GTP-U back to the ePDG.
%%
%% The static policies carry no local address in their template, so the
%% reconciler, which only considers policies whose template names this
%% pod's outer address, never treats them as orphans.
%%
%% The wildcard inbound and forward policies accept any inner source address
%% out of any SA of the interface. The negotiated traffic selector (TSi = the
%% UE's PAA, RFC 7296 clause 2.9, TS 33.402 clause 8.2) is enforced instead by
%% epdg_srccheck: an SA mark per UE, checked against the UE's address in
%% nftables, which costs no route-cache flush (KI-58, ADR-0042).
%% SPEC-DEVIATION: RFC 7296 clause 2.9, TS 33.402 clause 8.2 -- only with
%% EPDG_XFRM_SOURCE_CHECK=false, or when the nftables table cannot be
%% created (logged): then a UE can send packets with another UE's inner
%% address into that UE's bearer.

%% Static policies need the interface scope: in the node's global table a
%% wildcard inbound policy would claim the IMS IPsec gateway's packets too.
static_mode() ->
    epdg_config:get(xfrm_policy_mode, "static") =:= "static"
        andalso xfrm_if() =/= undefined.

%% Make sure the interface's wildcard inbound and forward policies for the
%% family of this UE's inner address exist. Idempotent per {if_id, family}
%% within this incarnation; the kernel side is an update (create-or-replace).
ensure_static(B, #{src := Src}, #state{static = Done} = State) ->
    #{id := IfId, name := Name} = xfrm_if(),
    Fam = case lists:member($:, Src) of true -> inet6; false -> inet end,
    Key = {IfId, Fam},
    case maps:is_key(Key, Done) of
        true ->
            {ok, State};
        false ->
            {Any, AnyAddr} = case Fam of
                inet  -> {"0.0.0.0/0", {0, 0, 0, 0}};
                inet6 -> {"::/0", {0, 0, 0, 0, 0, 0, 0, 0}}
            end,
            Base = #{src => Any, dst => Any, tmpl_src => AnyAddr,
                     tmpl_dst => AnyAddr, reqid => 0},
            case {do_create_policy(B, Base#{direction => in}),
                  do_create_policy(B, Base#{direction => fwd})} of
                {ok, ok} ->
                    logger:notice("XFRM: static ~p inbound and forward policies "
                                  "installed on ~s (if_id ~B)", [Fam, Name, IfId]),
                    {ok, State#state{static = Done#{Key => true}}};
                {In, Fwd} ->
                    logger:error("XFRM: installing the static ~p policies on ~s "
                                 "failed: in=~p fwd=~p", [Fam, Name, In, Fwd]),
                    {{error, static_policies}, State}
            end
    end;
ensure_static(_B, _Params, State) ->
    {{error, invalid_params}, State}.

%% The per-UE host route only exists in per-ue mode (see above).
maybe_local_route(B, Op, Dir, Dst, If) ->
    case static_mode() of
        true  -> ok;
        false -> local_route(B, Op, Dir, Dst, If)
    end.

%% Traffic the node itself sends to a UE (P-CSCF replies of a co-located
%% IPsec gateway) has to be routed into the interface, or no policy of ours
%% applies to it any more. One host route per attached UE in the instance's
%% local-origin table, which `iif lo' consults; it travels with the
%% outbound policy because that is the policy it feeds. per-ue mode only.
local_route(netlink, Op, out, Dst, #{name := Name, local_table := Table}) ->
    case {Op, epdg_xfrm_nl:route(Op, Dst, Name, Table)} of
        {replace, R} -> R;
        {del, _}     -> ok
    end;
local_route(ip, Op, out, Dst, #{name := Name, local_table := Table}) ->
    Fam = case lists:member($:, Dst) of true -> "ip -6"; false -> "ip" end,
    Cmd = io_lib:format("~s route ~s ~s dev ~s table ~B",
                        [Fam, atom_to_list(Op), Dst, Name, Table]),
    case Op of
        replace -> run_cmd(lists:flatten(Cmd));
        del     -> _ = epdg_exec:cmd(Cmd), ok
    end;
local_route(_Backend, _Op, _Dir, _Dst, _If) ->
    ok.

%%====================================================================
%% Scoped inventory commands
%%====================================================================

%% One kernel-filtered dump per direction (inbound: dst = us, outbound:
%% src = us); the address filter is an AND over src and dst, so "either
%% endpoint" takes two dumps.
state_dump(Key, LocalIP) ->
    Local = lists:flatten(ip_str(LocalIP)),
    {_, Dump} = epdg_exec:run("ip", ["xfrm", "state", "list", Key, Local,
                                     "proto", "esp"]),
    reduce_state_dump(Dump).

%% Of each SA only the "src A dst B" line and the "proto esp spi ..." line
%% are turned into a string; parse_state_block/1 reads nothing else. A string
%% is a list of characters (16 bytes each), so the full dump of 30,000 SAs
%% (20 MB of text, keys included) took several hundred MB every sweep and the
%% ePDG was OOM-killed at about 15,000 UEs.
-spec reduce_state_dump(binary()) -> string().
reduce_state_dump(Dump) ->
    lists:append([binary_to_list(L) ++ "\n" || L <- dump_lines(Dump),
                                              keep_state_line(L)]).

keep_state_line(<<"src ", _/binary>>) -> true;
keep_state_line(Line) ->
    case string:lexemes(Line, " \t") of
        [<<"proto">> | _] -> true;
        _                 -> false
    end.

%% Keep a policy block only if a "tmpl src A dst B" line names LocalIP.
%% A block starts at every unindented line (see split_blocks/1).
-spec own_policy_dump(inet:ip_address()) -> string().
own_policy_dump(LocalIP) ->
    Local = iolist_to_binary(ip_str(LocalIP)),
    {_, Dump} = epdg_exec:run("ip", ["xfrm", "policy", "list"]),
    {Last, Keep, Kept} =
        lists:foldl(
          fun(Line, {Blk, KeepBlk, Acc}) ->
                  {Blk1, Keep1, Acc1} =
                      case starts_block(Line) of
                          true  -> {[], false, keep_block(Blk, KeepBlk, Acc)};
                          false -> {Blk, KeepBlk, Acc}
                      end,
                  {[Line | Blk1], Keep1 orelse names_tmpl(Line, Local), Acc1}
          end, {[], false, []}, dump_lines(Dump)),
    lists:append(lists:reverse(keep_block(Last, Keep, Kept))).

keep_block(Blk, true, Acc) ->
    [lists:append([binary_to_list(L) ++ "\n" || L <- lists:reverse(Blk)]) | Acc];
keep_block(_Blk, false, Acc) ->
    Acc.

starts_block(<<C, _/binary>>) -> C =/= $\s andalso C =/= $\t;
starts_block(<<>>)            -> false.

names_tmpl(Line, Local) ->
    case string:lexemes(Line, " \t") of
        [<<"tmpl">>, _, A, _, B | _] -> A =:= Local orelse B =:= Local;
        [<<"tmpl">>, _, A | _]       -> A =:= Local;
        _                            -> false
    end.

%% The lines of a command output, without the empty remainder after the
%% last newline.
dump_lines(Dump) ->
    case lists:reverse(binary:split(Dump, <<"\n">>, [global])) of
        [<<>> | Rest] -> lists:reverse(Rest);
        Lines         -> lists:reverse(Lines)
    end.

%%====================================================================
%% Hardware offload detection
%%====================================================================

detect_hw_offload(Iface) ->
    {_, Out} = epdg_exec:run("ethtool", ["-k", Iface]),
    case re:run(Out, "^esp-hw-offload: on", [multiline, {capture, none}]) of
        match -> inline;
        nomatch ->
            case filelib:is_file("/dev/qat_adf_ctl") of
                true  -> crypto;
                false -> none
            end
    end.

%%====================================================================
%% Helpers
%%====================================================================

%% Success is exit status 0 with no output: `ip' prints only when it fails.
run_cmd(Cmd) ->
    case epdg_exec:cmd(Cmd) of
        {0, <<>>}  -> ok;
        {_, Error} -> {error, Error}
    end.

enc_alg_str(aes_cbc_128)       -> "cbc(aes)";
enc_alg_str(aes_cbc_192)       -> "cbc(aes)";
enc_alg_str(aes_cbc_256)       -> "cbc(aes)";
enc_alg_str(aes_gcm_128)       -> "rfc4106(gcm(aes))";
enc_alg_str(aes_gcm_192)       -> "rfc4106(gcm(aes))";
enc_alg_str(aes_gcm_256)       -> "rfc4106(gcm(aes))";
enc_alg_str(chacha20_poly1305) -> "rfc7539esp(chacha20,poly1305)";
enc_alg_str(_)                 -> "cbc(aes)".

auth_alg_str(hmac_sha1)   -> "hmac(sha1)";
auth_alg_str(aes_xcbc)    -> "xcbc(aes)";
auth_alg_str(hmac_sha256) -> "hmac(sha256)";
auth_alg_str(hmac_sha384) -> "hmac(sha384)";
auth_alg_str(hmac_sha512) -> "hmac(sha512)";
auth_alg_str(_)           -> "hmac(sha256)".

%% Kernel ICV truncation length (in bits) for each IKEv2 integrity
%% transform, per RFC 4868 / RFC 2404 / RFC 3566.
auth_trunc_bits(hmac_sha1)   -> 96;
auth_trunc_bits(aes_xcbc)    -> 96;
auth_trunc_bits(hmac_sha256) -> 128;
auth_trunc_bits(hmac_sha384) -> 192;
auth_trunc_bits(hmac_sha512) -> 256;
auth_trunc_bits(_)           -> 128.

dir_str(in)  -> "in";
dir_str(out) -> "out";
dir_str(fwd) -> "fwd".

ip_str({A,B,C,D}) ->
    io_lib:format("~B.~B.~B.~B", [A,B,C,D]);
ip_str({A,B,C,D,E,F,G,H}) ->
    inet:ntoa({A,B,C,D,E,F,G,H});
ip_str(S) when is_list(S) -> S;
ip_str(B) when is_binary(B) -> binary_to_list(B).

bin2hex(Bin) ->
    lists:flatten([io_lib:format("~2.16.0B", [B]) || <<B>> <= Bin]).

%%====================================================================
%% `ip xfrm ... list` output parsers
%%
%% Both parsers scan line-wise: an SA / policy block starts with an
%% UNINDENTED "src ... dst ..." line, everything indented (tab or
%% space) belongs to the current block. Fields are located by keyword
%% so extra tokens (priority, ptype, flags, if_id, ...) never break
%% the parse. Blocks missing a mandatory field are dropped rather
%% than guessed at — the reconciler must never delete on a misparse.
%%====================================================================

-spec parse_state_list(string()) ->
          [#{src := inet:ip_address(), dst := inet:ip_address(),
             spi := non_neg_integer(), reqid := non_neg_integer()}].
parse_state_list(Output) ->
    Blocks = split_blocks(Output),
    lists:filtermap(fun parse_state_block/1, Blocks).

parse_state_block([Head | Body]) ->
    HeadWords = string:lexemes(Head, " \t"),
    case {parse_addr_after("src", HeadWords),
          parse_addr_after("dst", HeadWords)} of
        {{ok, Src}, {ok, Dst}} ->
            %% "proto esp spi 0x05974942 reqid 93800770 mode tunnel"
            BodyWords = lists:append([string:lexemes(L, " \t") || L <- Body]),
            case {word_after("spi", BodyWords),
                  lists:member("esp", BodyWords)} of
                {{ok, "0x" ++ SpiHex}, true} ->
                    Reqid = case word_after("reqid", BodyWords) of
                        {ok, R} -> to_int(R, 0);
                        error   -> 0
                    end,
                    {true, #{src => Src, dst => Dst,
                             spi => list_to_integer(SpiHex, 16),
                             reqid => Reqid}};
                _ ->
                    false
            end;
        _ ->
            false
    end.

-spec parse_policy_list(string()) ->
          [#{src := string(), dst := string(), dir := in | out | fwd,
             tmpl_src := inet:ip_address() | undefined,
             tmpl_dst := inet:ip_address() | undefined,
             reqid := non_neg_integer()}].
parse_policy_list(Output) ->
    Blocks = split_blocks(Output),
    lists:filtermap(fun parse_policy_block/1, Blocks).

parse_policy_block([Head | Body]) ->
    HeadWords = string:lexemes(Head, " \t"),
    case {word_after("src", HeadWords), word_after("dst", HeadWords)} of
        {{ok, Src}, {ok, Dst}} ->
            BodyLines = [string:lexemes(L, " \t") || L <- Body],
            %% "dir in|out|fwd priority N" — socket policies print
            %% "socket in|out" instead and are skipped here.
            Dir = lists:foldl(
                    fun(Words, undefined) ->
                            case word_after("dir", Words) of
                                {ok, "in"}  -> in;
                                {ok, "out"} -> out;
                                {ok, "fwd"} -> fwd;
                                _           -> undefined
                            end;
                       (_, Acc) -> Acc
                    end, undefined, BodyLines),
            %% First template: "tmpl src A dst B" then
            %% "proto esp reqid N mode tunnel" on the next line.
            {TmplSrc, TmplDst} = first_tmpl(BodyLines),
            Reqid = first_tmpl_reqid(BodyLines),
            case Dir of
                undefined -> false;
                _ ->
                    {true, #{src => Src, dst => Dst, dir => Dir,
                             tmpl_src => TmplSrc, tmpl_dst => TmplDst,
                             reqid => Reqid}}
            end;
        _ ->
            false
    end.

first_tmpl([]) -> {undefined, undefined};
first_tmpl([["tmpl" | Rest] | _]) ->
    S = case parse_addr_after("src", Rest) of
        {ok, A} -> A;
        _       -> undefined
    end,
    D = case parse_addr_after("dst", Rest) of
        {ok, B} -> B;
        _       -> undefined
    end,
    {S, D};
first_tmpl([_ | T]) -> first_tmpl(T).

%% The reqid of the FIRST template, from the first "... reqid N ..."
%% line that follows a "tmpl" line.
first_tmpl_reqid(BodyLines) ->
    first_tmpl_reqid(BodyLines, false).

first_tmpl_reqid([], _SeenTmpl) -> 0;
first_tmpl_reqid([["tmpl" | _] | T], _) -> first_tmpl_reqid(T, true);
first_tmpl_reqid([Words | T], true) ->
    case word_after("reqid", Words) of
        {ok, R} -> to_int(R, 0);
        error   -> first_tmpl_reqid(T, true)
    end;
first_tmpl_reqid([_ | T], false) -> first_tmpl_reqid(T, false).

%% Group output lines into blocks: a block starts at every unindented
%% line, indented lines extend the current block.
split_blocks(Output) ->
    Lines = [L || L <- string:split(Output, "\n", all), string:trim(L) =/= ""],
    lists:reverse(lists:foldl(
      fun([C | _] = Line, Acc) when C =:= $\t; C =:= $\s ->
              case Acc of
                  [Cur | Rest] -> [Cur ++ [Line] | Rest];
                  []           -> []   %% indented line before any block: drop
              end;
         (Line, Acc) ->
              [[Line] | Acc]
      end, [], Lines)).

word_after(_Key, []) -> error;
word_after(Key, [Key, Next | _]) -> {ok, Next};
word_after(Key, [_ | T]) -> word_after(Key, T).

%% The word after Key, parsed as an IP address (SA endpoints and policy
%% templates print bare addresses; selectors print CIDR and would fail
%% here on purpose).
parse_addr_after(Key, Words) ->
    case word_after(Key, Words) of
        {ok, S} ->
            case inet:parse_address(S) of
                {ok, IP} -> {ok, IP};
                _        -> error
            end;
        error -> error
    end.

to_int(S, Default) ->
    case string:to_integer(S) of
        {N, ""} when is_integer(N) -> N;
        _ -> Default
    end.
