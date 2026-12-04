%%%-------------------------------------------------------------------
%%% @doc Per-UE state machine (gen_statem).
%%% Manages IKEv2/IPsec tunnel lifecycle for a single UE.
%%%
%%% States: idle → ike_sa_init → ike_auth → established
%%% @end
%%%-------------------------------------------------------------------
-module(epdg_ue_fsm).

-behaviour(gen_statem).

-export([start_link/1, handle_ikev2/4, get_state/1, get_info/1, disconnect/1]).
-export([init/1, callback_mode/0, terminate/3, code_change/4]).
-export([idle/3, ike_sa_init/3, ike_auth/3, established/3]).
%% The outer address Child SAs are keyed on; epdg_session_restore scopes
%% its kernel SA inventory to it.
-export([local_outer_ip/0]).

-ifdef(TEST).
%% Internal functions exercised by the EUnit suite (see test/). new_data_for_test/1
%% is a minimal #data constructor so tests can drive drain_action/1 without a
%% live SA (the #data record is otherwise private to this module).
-export([drain_action/1, find_notify/2, new_data_for_test/1,
         fragment_add/7,
         build_first_auth_chain/3, eap_only_selected/2, plmn_certificate/3,
         signature_hash_algorithms/1,
         classify_register_ue_result/1,
         build_notify_response/4, process_sa_init_payloads/1,
         sa_init_reply_port/1, parse_imsi_from_nai/1,
         format_proposal_notice/3,
         %% IPv6 PDN: inner selectors, CFG_REPLY contents, handover PAA
         ue6_selector/1, ip6_mask/2, build_cfg_reply/1,
         requested_handover_addrs/1,
         %% Session persistence: snapshot <-> #data roundtrip
         session_snapshot/1, data_from_snapshot/1,
         %% S2b teardown: whether and with what to send the Delete Session
         pgw_delete_params/1, s2b_delete_action/2,
         %% APN selection from the UE's IDr
         requested_apn/2, normalise_apn/2, apn_acceptable/1,
         response_idr/2, csr_reject_notify/1, with_linked_ebi/2,
         %% RFC 8784 PPK
         ppk_offer/2, ppk_decide/5, notify_data/2, ppk_weak_suite/1,
         %% Rekeying (CREATE_CHILD_SA)
         create_child_sa_kind/1, rekey_ike_params/1, rekey_child_params/1,
         child_ke/2, delete_targets/1, child_reqid/1]).
-endif.

%% ?UE6_PREFIX_LEN: CFG_REPLY prefix length, XFRM inner selectors, handover
%% prefix mask.
-include("epdg_ipv6.hrl").

-define(IKE_SA_INIT_TIMEOUT, 30000).
-define(IKE_AUTH_TIMEOUT,    60000).
-define(DPD_INTERVAL,        120000).
-define(DPD_TIMEOUT,         10000).
-define(DPD_RETRIES,             3).

%% MOBIKE notify message types (RFC 4555 §3.x / RFC 7296 §3.10.1).
-define(N_MOBIKE_SUPPORTED,    16396).
-define(N_UPDATE_SA_ADDRESSES, 16400).
-define(N_COOKIE2,             16401).
%% 3GPP TS 24.302 clause 8.1.2.3 / 8.2.9.2.
-define(N_DEVICE_IDENTITY,     41101).

%% IKEv2 Redirect notify message types (RFC 5685 §9).
-define(N_REDIRECT_SUPPORTED, 16406).
-define(N_REDIRECT,           16407).
-define(N_REDIRECT_FROM,      16408).
%% RFC 5998 section 4
-define(N_EAP_ONLY_AUTHENTICATION, 16417).
%% RFC 7427 §4: hash algorithms the UE can verify signatures with.
-define(N_SIGNATURE_HASH_ALGORITHMS, 16431).
%% RFC 8784 §3: post-quantum preshared keys.
-define(N_USE_PPK,      16435).
%% RFC 7383: IKEV2_FRAGMENTATION_SUPPORTED and the Encrypted Fragment payload.
-define(N_IKEV2_FRAGMENTATION_SUPPORTED, 16430).
-define(PL_SKF, 53).
%% Bounds of a request under reassembly; a UE has no reason to exceed them.
-define(MAX_RX_FRAGMENTS, 64).
-define(MAX_REASSEMBLED_BYTES, 65535).
%% Fragmented responses kept for retransmission (process dictionary).
-define(FRAGMENT_CACHE_SIZE, 4).
-define(N_PPK_IDENTITY, 16436).
-define(N_NO_PPK_AUTH,  16437).
-define(N_AUTHENTICATION_FAILED, 24).
%% CREATE_CHILD_SA (RFC 7296 §3.10.1)
-define(N_INVALID_SYNTAX,       7).
-define(N_NO_ADDITIONAL_SAS,   35).
-define(N_CHILD_SA_NOT_FOUND,  44).
-define(N_REKEY_SA,         16393).
%% How long a rekeyed IKE SA or Child SA is kept for the UE's DELETE
%% (and, for the IKE SA, for retransmits of the rekey request).
-define(REKEY_OLD_SA_LINGER, 60000).
%% TS 24.302 §8.1.2.2 Table 8.1.2.2-1 (private error notify types).
-define(N_NO_APN_SUBSCRIPTION, 9002).
-define(N_MAX_CONNECTION_REACHED, 8193).
-define(N_AUTHORIZATION_REJECTED, 9003).

%% MOBIKE return-routability (COOKIE2) check defaults (RFC 4555 §3.7).
%% Retransmit the COOKIE2 probe a few times (UDP) before giving up.
-define(MOBIKE_RR_TIMEOUT,      3000).
-define(MOBIKE_RR_RETRIES,         2).

%% Maximum jitter for graceful-drain teardown. Broadcast {drain, _} fans
%% out to every live UE FSM simultaneously; each FSM picks a random delay
%% in [0, ?DRAIN_MAX_JITTER_MS) before tearing its tunnel down so N UEs
%% don't all reconnect to a sibling pod in the same millisecond.
-define(DRAIN_MAX_JITTER_MS, 30000).

-record(data, {
    peer_ip          :: inet:ip_address() | undefined,
    peer_port        :: inet:port_number() | undefined,
    initiator_spi    :: non_neg_integer() | undefined,
    responder_spi    :: non_neg_integer() | undefined,
    imsi             :: binary() | undefined,
    apn              :: binary() | undefined,
    ike_sa           :: map() | undefined,
    child_sa         :: map() | undefined,
    eap_state        :: map() | undefined,
    pgw_session      :: map() | undefined,
    ue_inner_ip      :: inet:ip_address() | undefined,
    ue_inner_ip6     :: inet:ip_address() | undefined,
    message_id       :: non_neg_integer(),
    nonce_i          :: binary() | undefined,
    nonce_r          :: binary() | undefined,
    dh_group         :: non_neg_integer() | undefined,
    dh_public        :: binary() | undefined,
    dh_private       :: binary() | undefined,
    %% DH shared secret (g^ir mod p) used to derive SKEYSEED
    shared_secret    :: binary() | undefined,
    %% Negotiated IKE crypto suite as returned by epdg_ikev2_codec:select_proposal/1
    crypto_suite     :: map() | undefined,
    %% Key-derivation parameters from keys_params_for_suite/1
    keys_params      :: map() | undefined,
    %% SK_d, SK_ai, SK_ar, SK_ei, SK_er, SK_pi, SK_pr
    ike_keys         :: map() | undefined,
    %% IDr payload body (bytes after 4-byte reserved hdr) cached for AUTH signature
    idr_body         :: binary() | undefined,
    %% UE NAI (IDi payload data) for SWm user-name etc.
    ue_nai           :: binary() | undefined,
    %% DPD consecutive failure counter (RFC 7296 §2.4)
    dpd_failures     :: non_neg_integer(),
    %% IMEI or IMEISV digits from the UE's N(DEVICE_IDENTITY), and whether
    %% the ePDG asked for it (TS 24.302 clause 7.4.1.1).
    imei             :: binary() | undefined,
    device_identity_asked = false :: boolean(),
    %% True once the UE advertised N(MOBIKE_SUPPORTED) in IKE_AUTH and we
    %% confirmed it (RFC 4555 §3.1). Gates UPDATE_SA_ADDRESSES handling.
    mobike           :: boolean(),
    %% True once the UE advertised N(REDIRECT_SUPPORTED) in IKE_SA_INIT
    %% (RFC 5685 §4). Gates every REDIRECT path: we never redirect a UE
    %% that did not signal support.
    redirect_supported :: boolean(),
    %% RFC 7427 hash ids from the UE's IKE_SA_INIT request
    peer_sig_hashes = [] :: [non_neg_integer()],
    %% RFC 8784: true once both sides sent N(USE_PPK) in IKE_SA_INIT.
    use_ppk = false  :: boolean(),
    %% PPK_ID (type octet and identifier) of the PPK mixed into ike_keys;
    %% undefined: the keys are plain RFC 7296 keys.
    ppk_id           :: binary() | undefined,
    %% EAP identifier counter (monotonic per RFC 3748)
    eap_next_id      :: non_neg_integer(),
    %% X.509 certificate for IKEv2 responder auth (TS 33.402 §7.2.1)
    %% Default certificate: the ePDG's own first, then intermediates.
    cert_chain       :: [binary()] | undefined,
    private_key      :: term() | undefined,
    %% Stored IKE_SA_INIT request bytes (as received from the UE) for use
    %% when verifying the UE's AUTH payload (RFC 7296 §2.15 "InitiatorSigned
    %% Octets" = RealMessage1).
    ike_sa_init_req  :: binary() | undefined,
    %% Stored IKE_SA_INIT response bytes for AUTH signature (RFC 7296 §2.15)
    %% and retransmission (RFC 7296 §2.1).
    ike_sa_init_resp :: binary() | undefined,
    %% IDi payload body (IDType | reserved(3) | identity data) cached from
    %% the first IKE_AUTH request so we can recompute prf(SK_pi, IDi')
    %% when verifying the UE's MSK-AUTH after EAP-Success.
    idi_body         :: binary() | undefined,
    %% SWm (Diameter) session tying this UE to the AAA server; allocated
    %% on the first EAP-Response/Identity from the UE and reused across
    %% every DER/DEA round until teardown.
    swm_session_id   :: binary() | undefined,
    %% Origin-Host of the AAA that answered the first DEA. Per RFC 6733
    %% §6.8 and 3GPP TS 29.273, every follow-up DER for this session
    %% must carry this as Destination-Host so the DRA pins the route
    %% to the AAA instance that holds the EAP/session state.
    swm_dest_host    :: binary() | undefined,
    %% EAP Master Session Key delivered by the AAA via the success DEA
    %% (TS 33.402 §7.2.2). Used to compute the IKE_AUTH AUTH payload
    %% per RFC 7296 §2.16 (prf-PSK form of §2.15 with MSK as shared key).
    eap_msk          :: binary() | undefined,
    %% True once EAP-AKA' has completed successfully and we have sent
    %% EAP-Success to the UE; we then wait for the UE's final AUTH.
    eap_done         :: boolean(),
    %% S2b session metadata returned by the PGW, cached so FSM
    %% terminate/3 can issue a Delete-Session-Request with the right
    %% TEID + EBI.
    gtpu_teid_local  :: non_neg_integer() | undefined,
    gtpu_teid_pgw    :: non_neg_integer() | undefined,
    %% S2b dedicated bearers activated by the PGW via Create Bearer Request
    %% (TS 23.402 §7.11), keyed by the ePDG-assigned EPS Bearer ID. Each value
    %% is a map: #{ebi, local_u_teid, pgw_u_teid, pgw_u_ip, tft, filters,
    %% charging_id}. Dedicated bearers share this UE's single SWu IPsec SA;
    %% only the S2b user-plane leg is per-bearer.
    dedicated_bearers = #{} :: #{non_neg_integer() => map()},
    %% RFC 7296 §2.16 (IKE_AUTH with EAP): SAi2 / TSi / TSr are carried in
    %% the *first* IKE_AUTH message (alongside IDi) — the post-EAP-Success
    %% AUTH message only contains AUTH. We cache the raw payload bodies
    %% here when we decrypt that first message so finalize_ike_auth/N can
    %% pick the child-SA proposal + TS selectors from them once the AUTH
    %% round completes. If these stay `undefined` we end up falling back
    %% to default_child_suite() with peer_spi=0, which installs an
    %% outbound XFRM SA with SPI 0 and silently kills the downlink.
    sai2_body        :: binary() | undefined,
    tsi_body         :: binary() | undefined,
    tsr_body         :: binary() | undefined,
    %% UE's IKEv2 Configuration Payload (CFG_REQUEST) body from the first
    %% IKE_AUTH. Used to derive the requested PDN type (IPv4 / IPv6 / IPv4v6)
    %% so the ePDG can ask the PGW for a matching S2b PDN when dual-stack is
    %% enabled (epdg_config ipv6_enabled). RFC 7296 §3.15 / 3GPP TS 24.302.
    cp_body          :: binary() | undefined,
    %% Cached final IKE_AUTH response bytes for retransmission (RFC 7296
    %% §2.1: "If a request is retransmitted, the responder MUST send back
    %% its last response to that request").
    ike_auth_last_resp :: binary() | undefined,
    %% Message ID of the last IKE_AUTH request we responded to; used to
    %% detect retransmissions across all EAP round-trip stages.
    ike_auth_last_msg_id :: non_neg_integer() | undefined,
    %% Pending MOBIKE return-routability (COOKIE2) check (RFC 4555 §3.7).
    %% When set, an UPDATE_SA_ADDRESSES has been acknowledged and the IKE
    %% peer address re-pointed, but the kernel data-plane move is deferred
    %% until the UE echoes our COOKIE2 from the new address. Map of
    %% #{old_ip, new_ip, new_port, cookie, msg_id, retries}.
    rr_pending :: map() | undefined,
    %% Rekeying (RFC 7296 §2.8), see handle_create_child_sa/3.
    %% Message ID and response bytes of the last CREATE_CHILD_SA request
    %% answered on the current IKE SA, for retransmits.
    ccsa_last :: {non_neg_integer(), binary()} | undefined,
    %% Child SA pairs replaced by a rekey and not yet deleted by the UE;
    %% same maps as child_sa.
    old_child_sas = [] :: [map()],
    %% The IKE SA replaced by a rekey until the UE deletes it:
    %% #{rspi, ispi, keys_params, keys, ccsa_last}.
    old_ike :: map() | undefined,
    %% Responder SPI of the first IKE SA once the IKE SA was rekeyed: the
    %% id of the tunnel towards lawful interception, which must not
    %% change with a rekey.
    tunnel_id :: non_neg_integer() | undefined,
    %% RFC 7383: both sides sent N(IKEV2_FRAGMENTATION_SUPPORTED) in
    %% IKE_SA_INIT. Stays with the tunnel across a rekey of the IKE SA.
    frag_supported = false :: boolean(),
    %% Request under reassembly, see fragment_add/7.
    frag_rx :: map() | undefined,
    %% The last reassembled request, {MsgId, ExchangeType, Header, Message}:
    %% a later fragment 1 of it is a retransmission.
    frag_done :: {non_neg_integer(), non_neg_integer(), map(), binary()}
               | undefined
}).

%%====================================================================
%% API
%%====================================================================

%% A UE FSM is idle almost all its life (a DPD exchange or a rekey every few
%% minutes), but kept the heap it grew during the attach (IKE crypto, EAP,
%% S2b decoding) plus old-heap garbage: 40 KB right after an attach, and
%% 75-125 KB per tunnel at 50,000 tunnels (KI-173). Hibernating after
%% ue_hibernate_after_ms of inactivity garbage-collects it down to the live
%% state (about 8 KB) and drops the references to received datagrams; the
%% next message wakes it at the cost of one heap allocation.
start_link(InitContext) ->
    gen_statem:start_link(?MODULE, InitContext,
                          [{hibernate_after,
                            epdg_config:get(ue_hibernate_after_ms, 10000)}]).

-spec handle_ikev2(pid(), map(), binary(), inet:port_number() | undefined) -> ok.
handle_ikev2(Pid, Header, RawData, FromPort) ->
    gen_statem:cast(Pid, {ikev2, Header, RawData, FromPort}).

-spec get_state(pid()) -> {ok, atom()}.
get_state(Pid) ->
    gen_statem:call(Pid, get_state).

%% @doc Return a read-only snapshot of this UE session for the admin
%% `/admin/sessions' endpoint. Includes the UE's real (outer) source
%% address as observed on the SWu socket (`peer_ip'/`peer_port') — the
%% public/NAT'd IP the UE used to reach the ePDG (TS 23.402 untrusted
%% non-3GPP access). All values are normalised to JSON-friendly
%% binaries/integers/atoms by the caller.
-spec get_info(pid()) -> {ok, map()}.
get_info(Pid) ->
    gen_statem:call(Pid, get_info, 2000).

-spec disconnect(pid()) -> ok.
disconnect(Pid) ->
    gen_statem:cast(Pid, disconnect).

%%====================================================================
%% gen_statem callbacks
%%====================================================================

callback_mode() -> [state_functions, state_enter].

%% Restore path (epdg_session_restore): rebuild an ESTABLISHED session
%% from its persisted snapshot after a pod crash. Registers the routing
%% entries a normal attach would have created, re-registers the GTP-U
%% bearer(s), then adopts the surviving kernel XFRM state (same-node
%% restart) or re-installs it from the persisted key material
%% (rescheduled). Ends directly in `established' — the state-enter call
%% registers the RSPI, re-persists the snapshot and arms DPD. No IKE or
%% S2b signalling happens: from the UE's and the PGW's point of view the
%% session never went away. Any failure here crashes the start_child,
%% which the restore orchestrator logs and resolves by deleting the
%% stored entry (the UE then re-attaches normally via its own DPD).
init({restore, Snapshot, ExistingSAs}) ->
    Data = data_from_snapshot(Snapshot),
    #data{responder_spi = RSPI, initiator_spi = ISPI, imsi = IMSI,
          peer_ip = PeerIP, pgw_session = PGW} = Data,
    epdg_metrics:inc(ue_sessions_total),
    epdg_metrics:gauge_inc(ue_sessions_active),
    %% Route IKE retransmits / PGW-initiated bearer requests to this FSM
    %% again (the RSPI registration itself happens in established/enter).
    catch epdg_ue_registry:register_initiator(PeerIP, ISPI, self()),
    case PGW of
        #{local_c_teid := LocalCTeid} ->
            catch epdg_ue_registry:register_cteid(LocalCTeid, self());
        _ -> ok
    end,
    restore_gtpu(Data),
    restore_child_sas(Data, ExistingSAs),
    logger:notice("Session restored from store IMSI=~p RSPI=~.16B peer=~p "
                  "inner_ip=~p", [IMSI, value_or_zero(RSPI), PeerIP,
                                  Data#data.ue_inner_ip]),
    {ok, established, Data};

init(#{peer_ip := PeerIP, peer_port := PeerPort} = _Ctx) ->
    RSPI = epdg_ikev2_crypto:generate_spi(),
    epdg_metrics:inc(ue_sessions_total),
    epdg_metrics:gauge_inc(ue_sessions_active),
    {CertChain, PrivKey} = load_ike_certificate(),
    {ok, idle, #data{
        peer_ip       = PeerIP,
        peer_port     = PeerPort,
        responder_spi = RSPI,
        message_id    = 0,
        dpd_failures  = 0,
        mobike        = false,
        redirect_supported = false,
        eap_next_id   = 1,
        cert_chain    = CertChain,
        private_key   = PrivKey,
        eap_done      = false,
        ike_auth_last_resp = undefined,
        ike_auth_last_msg_id = undefined
    }}.

terminate(Reason, State, #data{responder_spi = RSPI, imsi = IMSI,
                                  peer_ip = PeerIP, initiator_spi = ISPI,
                                  child_sa = ChildSA, pgw_session = PGW,
                                  ue_nai = UeNai, ue_inner_ip = UeInnerIp,
                                  ue_inner_ip6 = UeInnerIp6,
                                  swm_session_id = SwmSessionId,
                                  swm_dest_host  = SwmDestHost} = Data0) ->
    %% SAs replaced by a rekey that the UE has not deleted yet.
    Data = lists:foldl(fun release_old_child/2, drop_old_ike(Data0),
                       Data0#data.old_child_sas),
    %% Lawful interception: the end of a tunnel that was up.
    case State of
        established -> epdg_li_feed:tunnel(down, session_info(established, Data));
        _ -> ok
    end,
    %% Tear down the kernel data plane for this session. Delete SAs by the
    %% full (src,dst,proto,spi) tuple — the SPI-only `deleteall` path does
    %% not reliably match espinudp SAs, which is why stale SAs accumulated
    %% across DPD teardown / re-attach cycles. Also drop the per-UE XFRM
    %% policies (keyed by the UE inner IP), which were never cleaned before.
    case ChildSA of
        #{spi_in := SpiIn, spi_out := SpiOut} ->
            delete_child_sas(PeerIP, ChildSA),
            delete_ue_policies(UeInnerIp, UeInnerIp6),
            %% Release the reconciler's ESP-SPI claim only AFTER the
            %% kernel state is gone (release-last, mirrors the
            %% claim-first in install_child_sas).
            catch epdg_ue_registry:unregister_esp_spis(SpiIn, SpiOut),
            %% After a Child SA rekey the policies' reqid is still claimed.
            Reqid = child_reqid(ChildSA),
            catch epdg_ue_registry:unregister_esp_spis(Reqid, Reqid);
        _ -> ok
    end,
    %% Release the PDN connection at the PGW (S2b Delete Session Request,
    %% TS 29.274 clause 7.2.9.1). Not when a newer session of the same IMSI
    %% superseded this one: the PGW replaced the PDN connection when it
    %% accepted the new Create Session Request, and a Delete with the old
    %% TEID could hit a reused one. Best effort, spawned like the SWm STR
    %% below (KI-4: the previous match keys never existed, so no Delete
    %% was ever sent).
    case s2b_delete_action(Reason, PGW) of
        {send, DeleteParams} -> maybe_send_s2b_delete(DeleteParams, IMSI);
        skip                 -> ok
    end,
    %% Release the SWm Diameter session toward the 3GPP AAA Server
    %% (TS 29.273 clause 7 session-termination procedure). Fire-and-forget
    %% from a detached process: session_termination_request/1 is a blocking
    %% gen_server:call with a 10 s+ timeout, while the UE FSM only gets a
    %% 5 s supervisor shutdown budget — blocking here would risk a brutal
    %% kill. During a full pod drain epdg_app:prep_stop/1 has already
    %% stopped the diameter service, so this is a harmless no-op then; it
    %% matters for per-UE detach (UE DELETE, DPD timeout).
    maybe_send_swm_str(SwmSessionId, SwmDestHost, IMSI, UeNai),
    case PGW of
        #{local_u_teid := LocalUTEID} ->
            %% Also drops this UE's dedicated bearers (they share the TUN).
            catch epdg_gtpu_forwarder:unregister_ue(LocalUTEID);
        _ -> ok
    end,
    case PGW of
        #{local_c_teid := LocalCTEID} ->
            catch epdg_ue_registry:unregister_cteid(LocalCTEID);
        _ -> ok
    end,
    catch epdg_ue_registry:unregister(RSPI),
    case {PeerIP, ISPI} of
        {IP, I} when IP =/= undefined, I =/= undefined ->
            catch epdg_ue_registry:unregister_initiator(IP, I);
        _ -> ok
    end,
    %% Orderly teardown forgets the persisted snapshot: everything above
    %% just released the kernel/S2b/SWm state, so restoring this session
    %% later would resurrect a corpse. A crashed pod never reaches
    %% terminate/3 — its entries stay for epdg_session_restore.
    catch epdg_session_store:delete_session(RSPI),
    epdg_metrics:gauge_dec(ue_sessions_active),
    logger:info("UE FSM terminated IMSI=~p RSPI=~.16B", [IMSI, value_or_zero(RSPI)]),
    ok.

code_change(_OldVsn, State, Data, _Extra) ->
    {ok, State, Data}.

%% Best-effort SWm Session-Termination-Request (STR, TS 29.273 clause 7).
%% Only meaningful once the UE was anchored to an AAA (swm_session_id set
%% on the first DER). Spawned so the blocking Diameter call never holds up
%% the FSM's terminate/3.
maybe_send_swm_str(undefined, _DestHost, _IMSI, _UeNai) ->
    ok;
maybe_send_swm_str(SessionId, DestHost, IMSI, UeNai) ->
    UserName = pick_user_name(UeNai, IMSI),
    Base = #{session_id => SessionId, termination_cause => 1},  %% DIAMETER_LOGOUT
    Args0 = case UserName of
        UN when is_binary(UN), byte_size(UN) > 0 -> Base#{user_name => UN};
        _                                        -> Base
    end,
    Args = case DestHost of
        DH when is_binary(DH), byte_size(DH) > 0 -> Args0#{destination_host => DH};
        _                                        -> Args0
    end,
    spawn(fun() ->
        case catch epdg_diameter_swm:session_termination_request(Args) of
            {ok, #{result_code := RC}} ->
                logger:info("SWm STR sent session_id=~s IMSI=~p result_code=~p",
                            [SessionId, IMSI, RC]);
            Other ->
                logger:info("SWm STR best-effort send result session_id=~s "
                            "IMSI=~p: ~p", [SessionId, IMSI, Other])
        end
    end),
    ok.

%% The PGW's S2b control TEID and the linked EBI, as the Delete Session
%% Request needs them, taken from the decoded Create Session Response kept
%% in #data.pgw_session (keys `pgw_c_fteid' and `ebi', see
%% epdg_gtpc_codec:decode_create_session_response/1). `none' when the PGW
%% never created a session for this UE. The stored EBI is the one the PGW
%% echoed or, failing that, the one the ePDG asked for (with_linked_ebi/2);
%% 5 is the fallback for a session stored before EBIs were assigned per PDN
%% connection, when the ePDG always asked for 5.
-spec pgw_delete_params(map() | undefined) ->
          {ok, #{pgw_c_teid := pos_integer(), ebi := 5..15}} | none.
pgw_delete_params(PGW) when is_map(PGW) ->
    case pgw_c_teid(PGW) of
        0    -> none;
        TEID -> {ok, #{pgw_c_teid => TEID, ebi => linked_ebi(PGW)}}
    end;
pgw_delete_params(_) ->
    none.

linked_ebi(#{ebi := E}) when is_integer(E), E >= 5, E =< 15 -> E;
linked_ebi(_) -> 5.

%% The Create Session Response with the EBI of the default bearer: the one
%% the PGW echoed, or else the one the ePDG asked for (Ebi).
with_linked_ebi(#{ebi := E} = Resp, _Ebi)
  when is_integer(E), E >= 5, E =< 15 ->
    Resp;
with_linked_ebi(Resp, Ebi) ->
    Resp#{ebi => Ebi}.

%% Claim the EPS bearer IDs this session uses (default bearer and
%% dedicated bearers) in the UE-wide pool, see epdg_ue_registry:claim_ebi/3.
%% Needed after a restore; for a live session the claims already exist.
claim_session_ebis(#data{imsi = IMSI, pgw_session = PGW,
                         dedicated_bearers = Beds}) when is_binary(IMSI) ->
    Ebis = [linked_ebi(PGW) || is_map(PGW)] ++ maps:keys(Beds),
    lists:foreach(
      fun(E) ->
              case epdg_ue_registry:claim_ebi_exact(IMSI, E, self()) of
                  ok -> ok;
                  {error, taken} ->
                      logger:warning("EBI ~B of IMSI=~p is held by another "
                                     "session", [E, IMSI])
              end
      end, Ebis);
claim_session_ebis(_) ->
    ok.

%% Whether terminate/3 releases the PDN connection at the PGW. Pure, so
%% the rule is testable without a live FSM.
-spec s2b_delete_action(term(), map() | undefined) -> {send, map()} | skip.
s2b_delete_action({shutdown, superseded}, _PGW) ->
    skip;
%% The PGW deleted the default bearer itself (PGW-initiated release); the PDN
%% connection no longer exists there, and its TEID may already be reused.
s2b_delete_action({shutdown, pgw_bearer_delete}, _PGW) ->
    skip;
s2b_delete_action(_Reason, PGW) ->
    case pgw_delete_params(PGW) of
        {ok, Params} -> {send, Params};
        none         -> skip
    end.

%% Best-effort S2b Delete Session Request. Spawned: the GTP-C call blocks
%% for up to the request timeout, longer than the FSM's 5 s shutdown budget.
maybe_send_s2b_delete(Params, IMSI) ->
    spawn(fun() ->
        case catch epdg_gtpc_client:delete_session_request(Params) of
            {ok, #{ies := IEs}} ->
                Cause = case lists:keyfind(cause, 1, IEs) of
                    {cause, <<C:8, _/binary>>} -> C;
                    _                          -> undefined
                end,
                logger:info("S2b Delete Session Response IMSI=~p pgw_c_teid=~p "
                            "cause=~p", [IMSI, maps:get(pgw_c_teid, Params), Cause]);
            Other ->
                logger:notice("S2b Delete Session Request IMSI=~p pgw_c_teid=~p "
                              "not confirmed: ~p",
                              [IMSI, maps:get(pgw_c_teid, Params), Other])
        end
    end),
    ok.

%%====================================================================
%% State: idle
%%====================================================================

idle(enter, _OldState, Data) ->
    {keep_state, Data, [{state_timeout, ?IKE_SA_INIT_TIMEOUT, timeout}]};

idle(cast, {ikev2, #{exchange_type := ike_sa_init} = Header, RawData, FromPort}, Data) ->
    handle_ike_sa_init_request(Header, RawData,
                               (refresh_peer_port(Data, FromPort))
                                   #data{ike_sa_init_req = RawData});

idle(cast, {ikev2, _, _, _}, Data) ->
    {keep_state, Data};

idle(cast, {drain, Reason}, Data) ->
    handle_drain(idle, Reason, Data);
idle(info, drain_stop, _Data) ->
    {stop, {shutdown, drained}};

idle(state_timeout, timeout, #data{peer_ip = PeerIP} = _Data) ->
    logger:warning("UE FSM idle timeout (no IKE_SA_INIT received) peer=~p", [PeerIP]),
    {stop, normal};

idle({call, From}, get_state, Data) ->
    {keep_state, Data, [{reply, From, {ok, idle}}]};
idle({call, From}, get_info, Data) ->
    {keep_state, Data, [{reply, From, {ok, session_info(idle, Data)}}]}.

%%====================================================================
%% State: ike_sa_init
%%====================================================================

ike_sa_init(enter, _OldState, Data) ->
    {keep_state, Data, [{state_timeout, ?IKE_AUTH_TIMEOUT, timeout}]};

ike_sa_init(cast, {ikev2, #{next_payload := ?PL_SKF} = Header, RawData, FromPort}, Data) ->
    handle_fragment(Header, RawData, FromPort, Data);

ike_sa_init(cast, {ikev2, #{exchange_type := ike_auth} = Header, RawData, FromPort}, Data) ->
    handle_ike_auth_request(Header, RawData, refresh_peer_port(Data, FromPort));

%% IKE_SA_INIT retransmit from the initiator: re-send our cached response bytes
%% (RFC 7296 §2.1 - responder MUST retransmit the same response, not regenerate).
ike_sa_init(cast, {ikev2, #{exchange_type := ike_sa_init} = Header, _RawData, FromPort},
            #data{peer_ip = PeerIP,
                  ike_sa_init_resp = Resp} = Data0)
  when is_binary(Resp), byte_size(Resp) > 0 ->
    Data = refresh_peer_port(Data0, FromPort),
    #data{peer_port = PeerPort} = Data,
    logger:info("IKE_SA_INIT retransmit detected, re-sending cached response "
                "(~p bytes) to ~p:~p", [byte_size(Resp), PeerIP, PeerPort]),
    catch ike_send(PeerIP, PeerPort, sa_init_reply_port(Header), Resp),
    {keep_state, Data};

ike_sa_init(cast, {ikev2, _, _, _}, Data) ->
    {keep_state, Data};

ike_sa_init(cast, {drain, Reason}, Data) ->
    handle_drain(ike_sa_init, Reason, Data);
ike_sa_init(info, drain_stop, _Data) ->
    {stop, {shutdown, drained}};

ike_sa_init(state_timeout, timeout,
            #data{peer_ip = PeerIP, initiator_spi = ISPI} = _Data) ->
    logger:warning("UE FSM ike_sa_init timeout (no IKE_AUTH received) "
                   "peer=~p ISPI=~.16B", [PeerIP, value_or_zero(ISPI)]),
    {stop, normal};

ike_sa_init({call, From}, get_state, Data) ->
    {keep_state, Data, [{reply, From, {ok, ike_sa_init}}]};
ike_sa_init({call, From}, get_info, Data) ->
    {keep_state, Data, [{reply, From, {ok, session_info(ike_sa_init, Data)}}]}.

%%====================================================================
%% State: ike_auth (EAP exchange in progress)
%%====================================================================

ike_auth(enter, _OldState, Data) ->
    {keep_state, Data, [{state_timeout, ?IKE_AUTH_TIMEOUT, timeout}]};

ike_auth(cast, {ikev2, #{next_payload := ?PL_SKF} = Header, RawData, FromPort}, Data) ->
    handle_fragment(Header, RawData, FromPort, Data);

%% RFC 7296 §2.1 retransmission: if we already responded to this MsgId,
%% retransmit the cached response instead of re-processing.
ike_auth(cast, {ikev2, #{exchange_type := ike_auth, message_id := MsgId} = _Header,
                _RawData, FromPort},
         #data{ike_auth_last_msg_id = MsgId, ike_auth_last_resp = LastResp,
               imsi = IMSI} = Data)
  when is_binary(LastResp), byte_size(LastResp) > 0 ->
    Data1 = refresh_peer_port(Data, FromPort),
    #data{peer_ip = PIP, peer_port = PP} = Data1,
    catch ike_send(PIP, PP, LastResp),
    logger:notice("ike_auth: retransmitting cached response (~B bytes) "
                  "msg_id=~B IMSI=~p", [byte_size(LastResp), MsgId, IMSI]),
    {keep_state, Data1};

ike_auth(cast, {ikev2, #{exchange_type := ike_auth} = Header, RawData, FromPort}, Data) ->
    handle_ike_auth_eap(Header, RawData, refresh_peer_port(Data, FromPort));

%% A UE may abandon the half-open IKE SA mid-auth with an INFORMATIONAL
%% DELETE (RFC 7296 §1.4.1). Handle it the same way as in `established`
%% so we ack and tear down rather than crashing on an unmatched event.
ike_auth(cast, {ikev2, #{exchange_type := informational} = Header, RawData, FromPort}, Data) ->
    handle_informational(Header, RawData, refresh_peer_port(Data, FromPort));

ike_auth(cast, disconnect, Data) ->
    _ = try_send_delete_informational(Data),
    {stop, {shutdown, aaa_abort}};

%% A newer session of the same IMSI took over (supersede_existing_session/2).
%% Distinct stop reason: terminate/3 must not send an S2b Delete for it.
ike_auth(cast, supersede, Data) ->
    _ = try_send_delete_informational(Data),
    {stop, {shutdown, superseded}};

%% The GTP-C client saw the PGW restart (Recovery IE change) or lost
%% its Echo heartbeat — every ongoing session is invalid, so tear down
%% cleanly and the UE will redial.
ike_auth(cast, pgw_restart, _Data) -> {stop, {shutdown, pgw_restart}};
ike_auth(cast, pgw_down,    _Data) -> {stop, {shutdown, pgw_unreachable}};

ike_auth(cast, {drain, Reason}, Data) ->
    handle_drain(ike_auth, Reason, Data);
ike_auth(info, drain_stop, _Data) ->
    {stop, {shutdown, drained}};

ike_auth(state_timeout, timeout, #data{peer_ip = PeerIP, imsi = IMSI} = _Data) ->
    logger:warning("UE FSM ike_auth timeout (EAP exchange abandoned) "
                   "peer=~p IMSI=~p", [PeerIP, IMSI]),
    {stop, normal};

ike_auth({call, From}, get_state, Data) ->
    {keep_state, Data, [{reply, From, {ok, ike_auth}}]};
ike_auth({call, From}, get_info, Data) ->
    {keep_state, Data, [{reply, From, {ok, session_info(ike_auth, Data)}}]}.

%%====================================================================
%% State: established (IPsec tunnel active)
%%====================================================================

established(enter, _OldState, #data{responder_spi = RSPI, imsi = IMSI,
                                     apn = Apn} = Data) ->
    %% A UE that lost connectivity (e.g. CPE NAT pinhole collapse) and
    %% re-dialled leaves its previous IKE SA + Child SAs behind until DPD
    %% reaps them. Supersede that stale session now so we don't run two
    %% live tunnels for one IMSI with overlapping XFRM SAs (which can make
    %% the kernel pick a stale outbound SPI and silently black-hole the
    %% downlink). Done BEFORE register/4 overwrites the IMSI reverse map.
    %% Per APN: the UE's tunnels to other APNs are other PDN connections
    %% (TS 24.302 §6.5.3) and stay up.
    supersede_existing_session(IMSI, Apn, RSPI),
    epdg_ue_registry:register(RSPI, self(), IMSI, Apn),
    %% A restored session re-claims its EPS bearer IDs (a fresh one
    %% already holds them; the claim is idempotent).
    claim_session_ebis(Data),
    logger:info("Tunnel established IMSI=~p RSPI=~.16B", [IMSI, RSPI]),
    epdg_metrics:inc(ike_tunnels_established_total),
    epdg_li_feed:tunnel(up, session_info(established, Data)),
    %% Persist the full session snapshot (no-op unless the session store
    %% is enabled) so a pod crash can restore this session.
    maybe_store_session(Data),
    Interval = epdg_config:get(dpd_interval, ?DPD_INTERVAL),
    {keep_state, Data, [{state_timeout, Interval, dpd}]};

established(cast, {ikev2, #{next_payload := ?PL_SKF} = Header, RawData, FromPort}, Data) ->
    handle_fragment(Header, RawData, FromPort, Data);

established(cast, {ikev2, #{responder_spi := OldRSPI} = Header, RawData, FromPort},
            #data{old_ike = #{rspi := OldRSPI}} = Data) ->
    %% For the IKE SA that a rekey replaced.
    handle_old_ike_message(Header, RawData, refresh_peer_port(Data, FromPort));

established(cast, {ikev2, #{exchange_type := informational, message_id := MsgId,
                           flags := Flags} = _Header, RawData, FromPort},
            #data{rr_pending = #{msg_id := MsgId}} = Data)
  when (Flags band 16#20) =/= 0 ->
    %% INFORMATIONAL response whose message-id matches our in-flight COOKIE2
    %% probe: this is the UE's return-routability echo (RFC 4555 §3.7).
    handle_rr_response(RawData, refresh_peer_port(Data, FromPort));

established(cast, {ikev2, #{exchange_type := informational, flags := Flags} = _Header,
                   _RawData, FromPort}, Data)
  when (Flags band 16#20) =/= 0 ->
    %% INFORMATIONAL response — this is the UE's reply to our DPD probe.
    Interval = epdg_config:get(dpd_interval, ?DPD_INTERVAL),
    {keep_state, (refresh_peer_port(Data, FromPort))#data{dpd_failures = 0},
     [{state_timeout, Interval, dpd}]};

established(cast, {ikev2, #{exchange_type := informational} = Header, RawData, FromPort}, Data) ->
    handle_informational(Header, RawData, refresh_peer_port(Data, FromPort));

established(cast, {ikev2, #{exchange_type := create_child_sa, flags := Flags},
                   _RawData, _FromPort}, Data)
  when (Flags band 16#20) =/= 0 ->
    %% A response: the ePDG never sends a CREATE_CHILD_SA request.
    {keep_state, Data};
established(cast, {ikev2, #{exchange_type := create_child_sa} = Header, RawData, FromPort}, Data) ->
    handle_create_child_sa(Header, RawData, refresh_peer_port(Data, FromPort));

established(cast, {ikev2, #{exchange_type := ike_auth, message_id := MsgId} = _Header,
                   _RawData, FromPort},
            #data{imsi = IMSI, ike_auth_last_resp = LastResp} = Data) ->
    %% RFC 7296 §2.1: retransmit our cached response to a retransmitted
    %% request. Without this, a single UDP packet loss on the final
    %% IKE_AUTH response leaves the UE stuck (never receives tunnel params).
    Data1 = refresh_peer_port(Data, FromPort),
    case LastResp of
        Bin when is_binary(Bin), byte_size(Bin) > 0 ->
            #data{peer_ip = PIP, peer_port = PP} = Data1,
            catch ike_send(PIP, PP, Bin),
            logger:notice("established: retransmitting IKE_AUTH response "
                          "(~B bytes) msg_id=~B IMSI=~p",
                          [byte_size(Bin), MsgId, IMSI]);
        _ ->
            logger:warning("established: ignoring unexpected ike_auth msg_id=~B "
                           "IMSI=~p (no cached response)", [MsgId, IMSI])
    end,
    %% UE is alive (it sent us a packet) — reset DPD.
    Interval = epdg_config:get(dpd_interval, ?DPD_INTERVAL),
    {keep_state, Data1#data{dpd_failures = 0},
     [{state_timeout, Interval, dpd}]};

established(cast, disconnect, Data) ->
    _ = try_send_delete_informational(Data),
    {stop, {shutdown, aaa_abort}};

established(cast, supersede, Data) ->
    _ = try_send_delete_informational(Data),
    {stop, {shutdown, superseded}};

%% The PDN connection is gone at the PGW: delete the IKE SA as well, so the
%% UE sets up a new one at once instead of keeping a dead tunnel until its
%% DPD gives up (KI-119).
established(cast, pgw_restart, Data) ->
    _ = try_send_delete_informational(Data),
    {stop, {shutdown, pgw_restart}};
established(cast, pgw_down, Data) ->
    _ = try_send_delete_informational(Data),
    {stop, {shutdown, pgw_unreachable}};

established(cast, {drain, Reason}, Data) ->
    handle_drain(established, Reason, Data);
established(info, drain_stop, #data{message_id = MsgId} = Data) ->
    %% Best-effort: tell the UE to abandon this IKE SA so it can redial
    %% a healthy node immediately rather than waiting for DPD. Any failure
    %% (missing keys, listener down) is logged and swallowed — we still
    %% tear the FSM down so the preStop deadline is honoured.
    case drain_action(Data) of
        {redirect, Gw} ->
            %% RFC 5685 §7: steer the UE to `redirect_target`, then STILL
            %% DELETE + stop so local XFRM/SA state and the S2b/SWm teardown
            %% always happen inside the shutdown budget regardless of how the
            %% client reacts to the REDIRECT.
            %%
            %% Both the REDIRECT and the DELETE are responder-initiated
            %% INFORMATIONAL exchanges, which consume the responder's own
            %% message-id space (RFC 7296 §2.2). try_send_delete_informational/1
            %% takes its id straight from #data.message_id, so hand it MsgId+1
            %% to keep the two exchanges on distinct, incrementing ids.
            _ = try_send_redirect_informational(Gw, Data),
            _ = try_send_delete_informational(Data#data{message_id = MsgId + 1});
        delete_only ->
            _ = try_send_delete_informational(Data)
    end,
    {stop, {shutdown, drained}};

established(state_timeout, dpd, #data{rr_pending = RR} = Data) when is_map(RR) ->
    %% A return-routability check is in flight; its COOKIE2 request doubles
    %% as a liveness probe (and shares the message-id counter), so skip the
    %% DPD probe this cycle and just reschedule.
    Interval = epdg_config:get(dpd_interval, ?DPD_INTERVAL),
    {keep_state, Data, [{state_timeout, Interval, dpd}]};
established(state_timeout, dpd, #data{dpd_failures = F, imsi = IMSI} = Data) ->
    MaxRetries = epdg_config:get(dpd_retries, ?DPD_RETRIES),
    case F >= MaxRetries of
        true ->
            logger:warning("DPD: peer unreachable after ~B probes, "
                           "terminating IMSI=~p", [F, IMSI]),
            epdg_metrics:inc(dpd_timeout_total),
            {stop, {shutdown, dpd_timeout}};
        false ->
            Data1 = send_dpd_probe(Data),
            Timeout = epdg_config:get(dpd_timeout, ?DPD_TIMEOUT),
            {keep_state, Data1#data{dpd_failures = F + 1},
             [{state_timeout, Timeout, dpd}]}
    end;

established({timeout, rr_check}, rr_timeout, #data{rr_pending = RR} = Data)
  when is_map(RR) ->
    handle_rr_timeout(RR, Data);
established({timeout, rr_check}, rr_timeout, Data) ->
    %% Stale timer fired after the check already resolved — ignore.
    {keep_state, Data};

%% The UE did not delete what it rekeyed: remove it without the UE.
established({timeout, old_ike}, drop, Data) ->
    {keep_state, drop_old_ike(Data)};
established({timeout, {old_child, SpiIn}}, drop,
            #data{old_child_sas = Olds} = Data) ->
    case [O || #{spi_in := S} = O <- Olds, S =:= SpiIn] of
        [Old | _] -> {keep_state, release_old_child(Old, Data)};
        []        -> {keep_state, Data}
    end;

established(cast, {gtpc_bearer_request, Kind, Req}, Data) ->
    handle_bearer_request(Kind, Req, Data);

established({call, From}, get_state, Data) ->
    {keep_state, Data, [{reply, From, {ok, established}}]};
established({call, From}, get_info, Data) ->
    {keep_state, Data, [{reply, From, {ok, session_info(established, Data)}}]}.

%%====================================================================
%% PGW-initiated dedicated bearer handling (TS 23.402 §7.11,
%% TS 29.274 §7.2.3/§7.2.7/§7.2.9.1)
%%
%% Over S2b the ePDG owns EPS Bearer ID assignment and the S2b-U user-plane
%% endpoint for dedicated bearers. The UE keeps a single SWu IPsec child SA
%% per PDN connection, so a dedicated bearer only adds an S2b-U GTP-U leg and
%% an uplink TFT classifier — no IKEv2/IPsec signalling toward the UE.
%%====================================================================

handle_bearer_request(create, #{seq_num := Seq, bearer_contexts := BCs},
                      #data{pgw_session = PGW,
                            dedicated_bearers = Beds,
                            gtpu_teid_local = DefLocalU,
                            imsi = IMSI} = Data) ->
    {NewBeds, RespBearers} =
        lists:foldl(fun(BC, Acc) -> create_one_bearer(BC, DefLocalU, IMSI, Acc) end,
                    {Beds, []}, BCs),
    logger:info("S2b Create Bearer: IMSI=~p added ~B dedicated bearer(s) ~p",
                [IMSI, length(RespBearers), [E || #{ebi := E} <- RespBearers]]),
    epdg_gtpc_client:send_bearer_response(
        #{kind => create, seq_num => Seq, teid => pgw_c_teid(PGW),
          bearers => lists:reverse(RespBearers)}),
    Data1 = Data#data{dedicated_bearers = NewBeds},
    maybe_store_session(Data1),
    {keep_state, Data1};

handle_bearer_request(update, #{seq_num := Seq, bearer_contexts := BCs},
                      #data{pgw_session = PGW,
                            dedicated_bearers = Beds,
                            gtpu_teid_local = DefLocalU} = Data) ->
    {NewBeds, RespBearers} =
        lists:foldl(fun(BC, Acc) -> update_one_bearer(BC, DefLocalU, Acc) end,
                    {Beds, []}, BCs),
    epdg_gtpc_client:send_bearer_response(
        #{kind => update, seq_num => Seq, teid => pgw_c_teid(PGW),
          bearers => lists:reverse(RespBearers)}),
    Data1 = Data#data{dedicated_bearers = NewBeds},
    maybe_store_session(Data1),
    {keep_state, Data1};

handle_bearer_request(delete, #{seq_num := Seq, ebis := Ebis},
                      #data{pgw_session = PGW,
                            dedicated_bearers = Beds,
                            imsi = IMSI} = Data) ->
    PgwCTeid = pgw_c_teid(PGW),
    %% The default (linked) bearer EBI echoed by the PGW in the Create Session
    %% Response, or the one the ePDG asked for (with_linked_ebi/2). The key is
    %% always present but may be `undefined' in a session stored by an
    %% older version, hence linked_ebi/1 and not maps:get/3.
    DefaultEbi = linked_ebi(PGW),
    RespBearers = [#{ebi => E} || E <- Ebis],
    case lists:member(DefaultEbi, Ebis) of
        true ->
            %% Deleting the linked (default) bearer releases the whole PDN
            %% connection (TS 29.274 §7.2.9.1). Acknowledge, delete the IKE
            %% SA towards the UE (TS 23.402, PDN GW initiated resource release
            %% with GTP on S2b: the ePDG releases the
            %% IPsec tunnel; with cause "reactivation requested", e.g. a
            %% PGW-C shutdown drain, the UE then sets up a new one, KI-119),
            %% then tear down. No S2b Delete Session: the PGW has already
            %% released the connection (s2b_delete_action/2).
            logger:info("S2b Delete Bearer (linked EBI ~p): IMSI=~p releasing "
                        "PDN connection", [DefaultEbi, IMSI]),
            epdg_gtpc_client:send_bearer_response(
                #{kind => delete, seq_num => Seq, teid => PgwCTeid,
                  linked_ebi => DefaultEbi}),
            _ = try_send_delete_informational(Data),
            {stop, {shutdown, pgw_bearer_delete}, Data};
        false ->
            NewBeds = lists:foldl(
                        fun(E, A) -> release_one_bearer(E, A, IMSI) end,
                        Beds, Ebis),
            logger:info("S2b Delete Bearer: IMSI=~p removed dedicated bearer(s) "
                        "~p", [IMSI, Ebis]),
            epdg_gtpc_client:send_bearer_response(
                #{kind => delete, seq_num => Seq, teid => PgwCTeid,
                  bearers => RespBearers}),
            Data1 = Data#data{dedicated_bearers = NewBeds},
            maybe_store_session(Data1),
            {keep_state, Data1}
    end.

%% Create a single dedicated bearer: assign an EBI, allocate the ePDG S2b-U
%% TEID, install the forwarder classifier, and accumulate the response context.
create_one_bearer(BC, DefLocalU, IMSI, {BAcc, RAcc}) ->
    Ebi     = assign_ebi(BC, BAcc, IMSI),
    LocalU  = new_teid(),
    {PgwUTeid, PgwUIp} = pgw_u_fteid_parts(maps:get(pgw_u_fteid, BC, undefined)),
    Tft     = maps:get(tft, BC, undefined),
    Filters = epdg_tft:parse(Tft),
    catch epdg_gtpu_forwarder:register_bearer(
            #{default_teid => DefLocalU, local_teid => LocalU,
              pgw_u_teid => PgwUTeid, pgw_u_ip => PgwUIp, filters => Filters}),
    Bearer = #{ebi => Ebi, local_u_teid => LocalU,
               pgw_u_teid => PgwUTeid, pgw_u_ip => PgwUIp,
               tft => Tft, filters => Filters,
               charging_id => maps:get(charging_id, BC, undefined)},
    %% The response echoes the PGW's user-plane F-TEID (pgw_u_teid/pgw_u_ip)
    %% back at instance 9 so the PGW-C can bind the Create Bearer Response to
    %% the pending bearer; without it Open5GS logs "No PGW TEID" and removes
    %% the bearer, collapsing the dedicated-bearer user plane.
    {BAcc#{Ebi => Bearer},
     [#{ebi => Ebi, u_teid => LocalU,
        pgw_u_teid => PgwUTeid, pgw_u_ip => PgwUIp} | RAcc]}.

%% Update a single dedicated bearer's TFT (re-pointing the uplink classifier).
%% An unknown EBI is still acknowledged so the PGW's procedure completes.
update_one_bearer(#{ebi := Ebi} = BC, DefLocalU, {BAcc, RAcc})
  when is_integer(Ebi) ->
    case maps:find(Ebi, BAcc) of
        {ok, Bearer} ->
            {NewTft, NewFilters} =
                case maps:get(tft, BC, undefined) of
                    undefined ->
                        {maps:get(tft, Bearer, undefined),
                         maps:get(filters, Bearer, [])};
                    Tft ->
                        {Tft, epdg_tft:parse(Tft)}
                end,
            catch epdg_gtpu_forwarder:register_bearer(
                    #{default_teid => DefLocalU,
                      local_teid   => maps:get(local_u_teid, Bearer),
                      pgw_u_teid   => maps:get(pgw_u_teid, Bearer),
                      pgw_u_ip     => maps:get(pgw_u_ip, Bearer),
                      filters      => NewFilters}),
            Bearer1 = Bearer#{tft => NewTft, filters => NewFilters},
            {BAcc#{Ebi => Bearer1}, [#{ebi => Ebi} | RAcc]};
        error ->
            {BAcc, [#{ebi => Ebi} | RAcc]}
    end;
update_one_bearer(_BC, _DefLocalU, Acc) ->
    Acc.

release_one_bearer(Ebi, BAcc, IMSI) ->
    case maps:take(Ebi, BAcc) of
        {Bearer, BAcc1} ->
            catch epdg_gtpu_forwarder:unregister_bearer(
                    maps:get(local_u_teid, Bearer)),
            release_ebi(IMSI, Ebi),
            BAcc1;
        error ->
            BAcc
    end.

%% EPS Bearer ID for a new dedicated bearer. The PGW does not assign it over
%% S2b, so the ePDG allocates the next EBI (6..15) that no bearer of this UE
%% uses, in any of its PDN connections (epdg_ue_registry:claim_ebi/3); if a
%% peer did include one, honour it.
assign_ebi(#{ebi := E}, _BAcc, IMSI) when is_integer(E), E >= 6, E =< 15 ->
    _ = claim_ebi_exact(IMSI, E),
    E;
assign_ebi(_BC, BAcc, IMSI) when is_binary(IMSI) ->
    case epdg_ue_registry:claim_ebi(IMSI, self(), lists:seq(6, 15)) of
        {ok, E} -> E;
        {error, no_free_ebi} -> next_free_ebi(lists:seq(6, 15), maps:keys(BAcc))
    end;
assign_ebi(_BC, BAcc, _IMSI) ->
    next_free_ebi(lists:seq(6, 15), maps:keys(BAcc)).

claim_ebi_exact(IMSI, E) when is_binary(IMSI) ->
    epdg_ue_registry:claim_ebi_exact(IMSI, E, self());
claim_ebi_exact(_IMSI, _E) ->
    ok.

release_ebi(IMSI, E) when is_binary(IMSI) ->
    epdg_ue_registry:release_ebi(IMSI, E, self());
release_ebi(_IMSI, _E) ->
    ok.

next_free_ebi([], _Used) -> 15;   %% pool exhausted (defensive)
next_free_ebi([E | T], Used) ->
    case lists:member(E, Used) of
        true  -> next_free_ebi(T, Used);
        false -> E
    end.

pgw_c_teid(#{pgw_c_fteid := #{teid := T}}) when is_integer(T) -> T;
pgw_c_teid(_) -> 0.

pgw_u_fteid_parts(#{teid := T, ip := IP}) when is_integer(T) -> {T, IP};
pgw_u_fteid_parts(_) -> {0, {0, 0, 0, 0}}.

%%====================================================================
%% IKE_SA_INIT handler
%%====================================================================

handle_ike_sa_init_request(#{initiator_spi := ISPI, next_payload := NextPL,
                              payload_data := PayloadBin,
                              message_id   := MsgId} = Header,
                            _RawData,
                            #data{responder_spi = RSPI,
                                  peer_ip = PeerIP, peer_port = PeerPort} = Data) ->
    LocalPort = sa_init_reply_port(Header),
    case epdg_ikev2_codec:decode_payloads(NextPL, PayloadBin) of
        {ok, Payloads} ->
            %% RFC 5685 §4: the UE advertises N(REDIRECT_SUPPORTED) in the
            %% IKE_SA_INIT request (unlike MOBIKE, which is signalled in
            %% IKE_AUTH). Remember it so the drain / IKE_AUTH redirect paths
            %% only ever redirect a UE that opted in.
            RedirectSupported = find_notify(?N_REDIRECT_SUPPORTED, Payloads),
            %% Responder-only: if a previously-redirected UE arrives carrying
            %% N(REDIRECT_FROM), log it for visibility but take no action.
            case find_notify(?N_REDIRECT_FROM, Payloads) of
                true ->
                    logger:info("IKE_SA_INIT from ~p:~p carries N(REDIRECT_FROM) "
                                "(ignored, responder-only)", [PeerIP, PeerPort]);
                false -> ok
            end,
            UsePpk = ppk_offer(find_notify(?N_USE_PPK, Payloads),
                               epdg_config:get(ike_ppk_mode, disabled)),
            %% RFC 8784 §6 asks to audit SAs that could have used a PPK
            %% and did not.
            case {UsePpk, epdg_config:get(ike_ppk_mode, disabled)} of
                {false, optional} ->
                    logger:info("IKE_SA_INIT from ~p:~p without USE_PPK: "
                                "this SA will not use a PPK", [PeerIP, PeerPort]);
                _ -> ok
            end,
            %% RFC 7383 section 2.3: fragmentation is used only when both
            %% sides announce it here.
            FragSupported =
                epdg_config:get(ike_fragmentation, true)
                andalso find_notify(?N_IKEV2_FRAGMENTATION_SUPPORTED, Payloads),
            Data1 = Data#data{redirect_supported = RedirectSupported,
                              use_ppk = UsePpk,
                              frag_supported = FragSupported,
                              peer_sig_hashes = signature_hash_algorithms(Payloads)},
            case process_sa_init_payloads(Payloads) of
                {ok, Parsed} ->
                    log_key_length_defaulted(Parsed, PeerIP, PeerPort),
                    send_sa_init_response(ISPI, MsgId, Parsed, LocalPort, Data1);
                {error, Reason} ->
                    logger:warning("IKE_SA_INIT from ~p:~p rejected: ~p "
                                   "(ISPI=~.16B RSPI=~.16B)",
                                   [PeerIP, PeerPort, Reason, ISPI, RSPI]),
                    send_notify_and_stop(ISPI, MsgId, Reason, LocalPort, Data)
            end;
        {error, DecodeErr} ->
            logger:warning("IKE_SA_INIT from ~p:~p payload decode error: ~p",
                           [PeerIP, PeerPort, DecodeErr]),
            send_notify_and_stop(ISPI, MsgId, invalid_syntax, LocalPort, Data)
    end.

%% The selected ENCR transform carries key_length_defaulted when the
%% initiator omitted the (mandatory) Key Length attribute and the codec
%% assumed 128 bits — worth an info line for support cases.
log_key_length_defaulted(#{suite := #{encr := #{id := EId,
                                                key_length_defaulted := true}}},
                         PeerIP, PeerPort) ->
    logger:info("IKE_SA_INIT from ~p:~p offered ENCR transform ~B without "
                "a Key Length attribute; assuming 128 bits",
                [PeerIP, PeerPort, EId]);
log_key_length_defaulted(_, _, _) ->
    ok.

%% Extract and validate SA / KE / Nonce payloads.
process_sa_init_payloads(Payloads) ->
    case epdg_ikev2_codec:find_payload(sa, Payloads) of
        {ok, #{data := SAData}} ->
            case epdg_ikev2_codec:decode_sa_payload(SAData) of
                {ok, Proposals} ->
                    log_sa_proposals(Proposals),
                    KEPeek = case epdg_ikev2_codec:find_payload(ke, Payloads) of
                        {ok, #{data := <<DHGrp:16, _Rsv:16, _/binary>>}} ->
                            DHGrp;
                        _ -> undefined
                    end,
                    logger:notice("IKE_SA_INIT KE DH group advertised=~p", [KEPeek]),
                    case epdg_ikev2_codec:select_proposal(Proposals) of
                        {ok, Suite} ->
                            #{encr := #{id := EId, attrs := EA},
                              prf  := #{id := PId},
                              integ := Ig,
                              dh   := #{id := DId}} = Suite,
                            IntegDesc = case Ig of
                                none -> none;
                                #{id := IId} -> IId
                            end,
                            logger:notice("IKE_SA_INIT chose suite encr=~p(~p) "
                                          "prf=~p integ=~p dh=~p",
                                          [EId, EA, PId, IntegDesc, DId]),
                            with_ke_and_nonce(Suite, Payloads);
                        {error, SelErr} ->
                            logger:warning("IKE_SA_INIT select_proposal rejected: ~p",
                                           [SelErr]),
                            {error, no_proposal_chosen}
                    end;
                {error, DErr} ->
                    logger:warning("IKE_SA_INIT decode_sa_payload failed: ~p",
                                   [DErr]),
                    {error, invalid_syntax}
            end;
        error ->
            {error, invalid_syntax}
    end.

%% Dump every transform in every proposal the UE sent so we can tell, from
%% runtime evidence, which algorithm/keylen/DH combo was offered and which
%% of our predicates (is_supported_encr/prf/integ/dh) is rejecting it.
log_sa_proposals(Proposals) ->
    logger:notice("IKE_SA_INIT peer offered ~B proposal(s)", [length(Proposals)]),
    lists:foreach(fun(#{number := N, protocol_id := Proto,
                        transforms_data := TData} = _Prop) ->
        case epdg_ikev2_codec:decode_transforms(TData) of
            {ok, Transforms} ->
                {Fmt, Args} = format_proposal_notice(N, Proto, Transforms),
                logger:notice(Fmt, Args);
            {error, TErr} ->
                logger:warning("  proposal #~B transforms decode failed: ~p",
                               [N, TErr])
        end
    end, Proposals).

%% Format string + args for one `proposal #N … transforms=…` notice.
%% The transforms argument stays an iolist (no lists:flatten) and is
%% interpolated with ~s so logger_formatter cannot apply ~P/~W depth
%% limiting to it.
format_proposal_notice(N, Proto, Transforms) ->
    Summary = [format_transform(T) || T <- Transforms],
    {"  proposal #~B proto=~B transforms=~s",
     [N, Proto, lists:join(", ", Summary)]}.

format_transform(#{type := Type, id := Id, attrs := Attrs}) ->
    AttrStr = case maps:get(key_length, Attrs, undefined) of
        undefined -> "";
        KL -> io_lib:format("/keylen=~B", [KL])
    end,
    io_lib:format("~s:~B~s", [atom_to_list(Type), Id, AttrStr]).

with_ke_and_nonce(Suite, Payloads) ->
    case epdg_ikev2_codec:find_payload(ke, Payloads) of
        {ok, #{data := KEData}} ->
            case epdg_ikev2_codec:decode_ke_payload(KEData) of
                {ok, {PeerDHGroup, PeerPub}} ->
                    #{dh := #{id := SelectedDH}} = Suite,
                    case PeerDHGroup =:= SelectedDH of
                        true ->
                            %% RFC 7296 §3.4: the KE data length is fixed by
                            %% the group (MODP values are zero-padded to the
                            %% modulus length). A wrong-length value is
                            %% malformed — reject it up front instead of
                            %% failing later in dh_compute and holding the
                            %% FSM open until the ike_sa_init timeout.
                            ExpectedLen = epdg_ikev2_crypto:dh_pub_len(SelectedDH),
                            case ExpectedLen =:= any orelse
                                 byte_size(PeerPub) =:= ExpectedLen of
                                true ->
                                    with_nonce(Suite, PeerPub, Payloads);
                                false ->
                                    logger:warning(
                                        "KE public value has ~B bytes, group ~B "
                                        "requires ~B — rejecting",
                                        [byte_size(PeerPub), SelectedDH,
                                         ExpectedLen]),
                                    {error, invalid_syntax}
                            end;
                        false ->
                            %% Carry the group we accepted from the UE's own
                            %% SA proposal so the INVALID_KE_PAYLOAD notify
                            %% tells it which group to retry with.
                            {error, {invalid_ke_payload, SelectedDH}}
                    end;
                {error, _} -> {error, invalid_syntax}
            end;
        error ->
            {error, invalid_syntax}
    end.

with_nonce(Suite, PeerPub, Payloads) ->
    case epdg_ikev2_codec:find_payload(nonce, Payloads) of
        {ok, #{data := NonceI}} when byte_size(NonceI) >= 16,
                                      byte_size(NonceI) =< 256 ->
            {ok, #{suite => Suite, peer_dh_pub => PeerPub, nonce_i => NonceI}};
        _ ->
            {error, invalid_syntax}
    end.

%% Build and transmit the IKE_SA_INIT response; transition to ike_sa_init state.
%%
%% P2 extension point (RFC 5685 §5): a redirect MAY also be issued here, in
%% the IKE_SA_INIT response, by adding {notify, encode_notify_payload(0,
%% ?N_REDIRECT, <<>>, encode_redirect_notify_data(GwType, GwId, NonceI))} —
%% note the third arg MUST echo the client's Ni. This form is unauthenticated
%% (the IKE SA is not yet established), so it is not implemented here; the
%% authenticated IKE_AUTH-time and active-session INFORMATIONAL redirects are
%% preferred.
send_sa_init_response(ISPI, MsgId,
                       #{suite := Suite, peer_dh_pub := PeerPub, nonce_i := NonceI},
                       LocalPort,
                       #data{responder_spi = RSPI, peer_ip = PeerIP,
                             peer_port = PeerPort, cert_chain = CertChain} = Data) ->
    #{dh := #{id := DHGroupId}} = Suite,
    {DHPub, DHPriv} = epdg_ikev2_crypto:dh_generate(DHGroupId),

    %% DH shared secret for later SKEYSEED computation in IKE_AUTH.
    SharedSecret =
        try epdg_ikev2_crypto:dh_compute(DHGroupId, PeerPub, DHPriv)
        catch _:Err ->
            logger:warning("DH compute failed: ~p", [Err]),
            <<>>
        end,

    NonceR = epdg_ikev2_crypto:generate_nonce(),

    %% Encode response payloads: SA_r | KE_r | Nonce_r | [CERTREQ]
    SAPayload    = epdg_ikev2_codec:encode_sa_response(Suite#{spi => <<>>}),
    KEPayload    = epdg_ikev2_codec:encode_ke_payload(DHGroupId, DHPub),
    NoncePayload = epdg_ikev2_codec:encode_nonce_payload(NonceR),

    %% RFC 7296 §2.23: responder MUST include NAT_DETECTION_SOURCE_IP and
    %% NAT_DETECTION_DESTINATION_IP notifies in the IKE_SA_INIT response.
    %% Each hash = SHA1(SPIi || SPIr || IP || Port), with SPIs as 8-byte
    %% values and port as 2 bytes. The UE compares our
    %% NAT_DETECTION_DESTINATION_IP against SHA1(SPIi||SPIr||dst_it_sent_to
    %% || port) — in a K8s pod we hash our internal pod IP (e.g.
    %% 10.0.4.49), while the UE sends to our public/NATed IP, so the
    %% hashes inevitably differ and the UE recognises the ePDG is behind
    %% a NAT and switches subsequent IKE + ESP to UDP/4500. Without these
    %% notifies strongSwan/iOS/Android stay on port 500 and emit pure
    %% ESP (IP proto 50), which Kubernetes CNIs/LBs drop, so no ESP ever
    %% reaches the pod's XFRM.
    %% Per RFC 7296 §2.23: SOURCE hash = hash of IP/port the packet is
    %% SENT FROM (us, the responder); DESTINATION hash = hash of IP/port
    %% the packet is SENT TO (the UE). An earlier iteration had these
    %% swapped — correct now.
    OurIpBin = ip_bytes(local_hash_ip()),
    UeIpBin  = ip_bytes(PeerIP),
    OurPort  = LocalPort,
    UePort   = PeerPort,
    NatSourceHash =
        crypto:hash(sha, <<ISPI:64, RSPI:64, OurIpBin/binary, OurPort:16>>),
    NatDestHash =
        crypto:hash(sha, <<ISPI:64, RSPI:64, UeIpBin/binary,  UePort:16>>),
    NatSourceNotify = epdg_ikev2_codec:encode_notify_payload(0, 16388, <<>>, NatSourceHash),
    NatDestNotify   = epdg_ikev2_codec:encode_notify_payload(0, 16389, <<>>, NatDestHash),

    %% Standard ordering (matches strongSwan / cisco / RFC §1.2 example):
    %% SA, KE, Nonce, [CERTREQ], N(NAT_SOURCE), N(NAT_DESTINATION).
    Payloads1 = [{sa, SAPayload}, {ke, KEPayload}, {nonce, NoncePayload}],
    Payloads2 = case CertChain of
        undefined -> Payloads1;
        _ ->
            CertReq = epdg_ikev2_codec:encode_certreq_payload(<<>>),
            Payloads1 ++ [{certreq, CertReq}]
    end,
    %% RFC 8784 §3: answer the UE's N(USE_PPK) when this ePDG uses PPKs.
    PpkChain = case Data#data.use_ppk of
        true  -> [{notify, epdg_ikev2_codec:encode_notify_payload(
                              0, ?N_USE_PPK, <<>>, <<>>)}];
        false -> []
    end,
    FragChain = case Data#data.frag_supported of
        true  -> [{notify, epdg_ikev2_codec:encode_notify_payload(
                              0, ?N_IKEV2_FRAGMENTATION_SUPPORTED, <<>>, <<>>)}];
        false -> []
    end,
    Payloads = Payloads2 ++ [{notify, NatSourceNotify},
                             {notify, NatDestNotify}] ++ PpkChain ++ FragChain,

    {FirstPL, PayloadBin} = epdg_ikev2_codec:encode_payloads(Payloads),

    %% Flags: Response (0x20), not Initiator (we are responder).
    RespBytes = epdg_ikev2_codec:encode_header(
        #{initiator_spi     => ISPI,
          responder_spi     => RSPI,
          next_payload      => FirstPL,
          exchange_type_raw => 34,  %% IKE_SA_INIT
          flags             => 16#20,
          message_id        => MsgId,
          payload_bin       => PayloadBin}),

    case ike_send(PeerIP, PeerPort, LocalPort, RespBytes) of
        ok -> ok;
        {error, SendErr} ->
            logger:warning("Failed to send IKE_SA_INIT response to ~p:~p: ~p",
                           [PeerIP, PeerPort, SendErr])
    end,

    %% Register SPI and (peer_ip, ispi) so subsequent messages + retransmits
    %% reach this FSM.
    epdg_ue_registry:register(RSPI, self(), undefined),
    epdg_ue_registry:register_initiator(PeerIP, ISPI, self()),

    NewData = Data#data{
        initiator_spi    = ISPI,
        nonce_i          = NonceI,
        nonce_r          = NonceR,
        dh_group         = DHGroupId,
        dh_public        = DHPub,
        dh_private       = DHPriv,
        shared_secret    = SharedSecret,
        crypto_suite     = Suite,
        ike_sa_init_resp = RespBytes
    },
    {next_state, ike_sa_init, NewData}.

%% Send a NOTIFY response and terminate cleanly — avoids log-noisy crash reports.
send_notify_and_stop(ISPI, MsgId, Reason, LocalPort,
                      #data{responder_spi = RSPI, peer_ip = PeerIP,
                            peer_port = PeerPort} = Data) ->
    RespBytes = build_notify_response(ISPI, RSPI, MsgId, Reason),
    catch ike_send(PeerIP, PeerPort, LocalPort, RespBytes),
    {stop, normal, Data}.

%% Local port an IKE_SA_INIT response is sent from: the one the request
%% arrived on. RFC 7296 §2.11 requires the response to come from the address
%% and port the request was sent to, and §2.23 lets an initiator use UDP/4500
%% from its very first message. Answering such a request from 500 (as this
%% code used to, unconditionally) sends a datagram the UE's NAT has no
%% mapping for, so the UE never sees it and retransmits until it gives up.
%% The peer's source port says nothing here: a NAT'd UE sends IKE_SA_INIT to
%% 500 from an arbitrary port. Headers without local_port (tests, callers
%% that predate it) keep the classic port.
-spec sa_init_reply_port(map()) -> 500 | 4500.
sa_init_reply_port(#{local_port := 4500}) -> 4500;
sa_init_reply_port(_Header)               -> 500.

%% Build the unprotected IKE_SA_INIT error response for a rejection reason.
%% For INVALID_KE_PAYLOAD the responder has not committed to an IKE SA
%% (the UE will retry IKE_SA_INIT from scratch with the indicated group),
%% so per RFC 7296 the response carries a zero responder SPI — our
%% pre-generated RSPI must not leak into it.
build_notify_response(ISPI, RSPI, MsgId, Reason) ->
    NotifyType = notify_type_for_reason(Reason),
    RSPI1 = case NotifyType of
        17 -> 0;
        _  -> RSPI
    end,
    NotifyPayload = epdg_ikev2_codec:encode_notify_payload(
        0, NotifyType, <<>>, notify_data_for_reason(Reason)),
    {FirstPL, PayloadBin} = epdg_ikev2_codec:encode_payloads(
        [{notify, NotifyPayload}]),
    epdg_ikev2_codec:encode_header(
        #{initiator_spi     => ISPI,
          responder_spi     => RSPI1,
          next_payload      => FirstPL,
          exchange_type_raw => 34,
          flags             => 16#20,
          message_id        => MsgId,
          payload_bin       => PayloadBin}).

notify_type_for_reason(no_proposal_chosen)        -> 14;
notify_type_for_reason({invalid_ke_payload, _})   -> 17;
notify_type_for_reason(invalid_ke_payload)        -> 17;
notify_type_for_reason(invalid_syntax)            -> 7;
notify_type_for_reason(_)                         -> 7.

%% RFC 7296 §1.2/§2.7: an INVALID_KE_PAYLOAD notification carries the
%% responder's accepted DH group as a two-octet big-endian integer so the
%% UE can retry with that group in a single re-negotiation round trip.
%% Fallback group is 14 (2048-bit MODP, RFC 3526).
notify_data_for_reason({invalid_ke_payload, Group}) -> <<Group:16>>;
notify_data_for_reason(invalid_ke_payload)          -> <<14:16>>;
notify_data_for_reason(_)                           -> <<>>.

value_or_zero(undefined) -> 0;
value_or_zero(N)         -> N.

%%====================================================================
%% IKE_AUTH handler (initial, first UE → ePDG encrypted exchange)
%%
%% Flow per RFC 7296 §1.2 / TS 33.402 §7.2.2:
%%   1. Derive SK_d/SK_a{i,r}/SK_e{i,r}/SK_p{i,r} from SKEYSEED.
%%   2. Decrypt the SK payload (RFC 5282 AEAD wire format).
%%   3. Parse inner chain: IDi (NAI), [CERT], [CERTREQ], [IDr], [SAi2,
%%      TSi, TSr, CP, etc.]. For EAP-AKA' the UE sends no AUTH.
%%   4. Build responder IDr (FQDN from config).
%%   5. Compute AUTH signature = sign(IKE_SA_INIT_resp | Nonce_i |
%%      prf(SK_pr, IDr')). Body of IDr (type + reserved + data) is used.
%%   6. Encode inner response chain: IDr | CERT | AUTH | EAP-Req/Identity.
%%      (Real EAP-AKA'/Challenge arrives via SWm in the next patch.)
%%   7. Encrypt inside SK + send. Transition to ike_auth.
%%====================================================================

handle_ike_auth_request(Header, RawData,
                        #data{shared_secret = SharedSecret,
                              nonce_i = NonceI, nonce_r = NonceR,
                              crypto_suite = Suite,
                              initiator_spi = ISPI, responder_spi = RSPI,
                              cert_chain = DefaultChain,
                              private_key = DefaultKey,
                              peer_sig_hashes = PeerSigHashes,
                              ike_sa_init_resp = IkeSaInitRespBytes,
                              peer_ip = PeerIP, peer_port = PeerPort,
                              eap_next_id = EapId} = Data) ->
    #{message_id := MsgId, flags := InFlags} = Header,

    case prerequisites_ok(Data) of
        {error, Reason} ->
            logger:warning("IKE_AUTH rejected: ~p peer=~p:~p", [Reason, PeerIP, PeerPort]),
            {stop, normal, Data};
        ok ->
            case epdg_ikev2_codec:keys_params_for_suite(Suite) of
                {error, KPErr} ->
                    logger:warning("IKE_AUTH: unsupported crypto suite: ~p", [KPErr]),
                    {stop, normal, Data};
                {ok, KeyParams} ->
                    %% Derive IKE SA keys (SKEYSEED + SK_*) now that we have
                    %% NonceI/NonceR/SharedSecret and a ready params map.
                    %% RFC 7296 §2.14 seeds prf+ with Ni|Nr|SPIi|SPIr; pass
                    %% both SPIs as 8-byte big-endian binaries.
                    KeyParams2 = KeyParams#{spi_i => <<ISPI:64>>,
                                             spi_r => <<RSPI:64>>},
                    Keys = epdg_ikev2_crypto:derive_ike_keys(
                             SharedSecret, NonceI, NonceR, KeyParams2),
                    logger:info("IKE_AUTH keys derived ISPI=~.16B RSPI=~.16B "
                                "prf=~p aead=~p enc_key_len=~p integ_key_len=~p",
                                [ISPI, RSPI,
                                 maps:get(prf, KeyParams),
                                 maps:get(is_aead, KeyParams),
                                 maps:get(enc_key_len, KeyParams),
                                 maps:get(integ_key_len, KeyParams)]),

                    %% Decrypt the SK payload. The peer is the initiator so
                    %% they used SK_ei / SK_ai.
                    case epdg_ikev2_crypto:decode_encrypted_message(
                           KeyParams, Keys, initiator, RawData) of
                        {error, DErr} ->
                            logger:warning("IKE_AUTH: decrypt failed: ~p "
                                           "peer=~p:~p", [DErr, PeerIP, PeerPort]),
                            {stop, normal, Data};
                        {ok, #{payloads := InnerPayloads} = Decoded} ->
                            logger:info("IKE_AUTH decrypted: ~p inner payloads",
                                        [length(InnerPayloads)]),
                            %% First message the UE sends encrypted: IDi,
                            %% SAi2, TSi/TSr and the CFG_REQUEST all live
                            %% in here. IMSI is not known yet, so this
                            %% document is keyed on the SPI pair.
                            mirror_in(Header, Decoded, Data),
                            {IDiType, UeNai, IDiBody} = extract_idi(InnerPayloads),
                            %% RFC 7296 §2.16: SAi2 / TSi / TSr arrive in
                            %% this first IKE_AUTH request together with IDi
                            %% (not in the post-EAP-Success AUTH message),
                            %% so capture them now for finalize_ike_auth/N.
                            Sai2Body = stash_payload_body(sa,  InnerPayloads),
                            TsiBody  = stash_payload_body(tsi, InnerPayloads),
                            TsrBody  = stash_payload_body(tsr, InnerPayloads),
                            %% RFC 7296 §3.15: the UE's CFG_REQUEST (what IP
                            %% versions it wants) rides in this first IKE_AUTH.
                            CpBody   = stash_payload_body(cp,  InnerPayloads),
                            %% RFC 4555 §3.1: the UE signals MOBIKE in the
                            %% first IKE_AUTH request via N(MOBIKE_SUPPORTED).
                            Mobike = find_notify(?N_MOBIKE_SUPPORTED, InnerPayloads),
                            IMSI = parse_imsi_from_nai(UeNai),
                            logger:info("IKE_AUTH IDi type=~p data=~p IMSI=~p mobike=~p",
                                        [IDiType, UeNai, IMSI, Mobike]),

                            %% TS 24.302 §7.2.2.1: the UE names the APN of this PDN connection
                            %% in IDr; no IDr means the default APN. Checked here, before EAP
                            %% starts, so a refused APN costs no SWm session.
                            OwnFqdn = list_to_binary(
                                          epdg_config:ike_id_fqdn_for_imsi(IMSI)),
                            Apn = case requested_apn(InnerPayloads, OwnFqdn) of
                                      default -> default_apn();
                                      ReqApn  -> ReqApn
                                  end,
                            %% RFC 8784 §3 table 1: PPK mandatory and no
                            %% USE_PPK exchanged ends here, before EAP
                            %% starts, so it costs no SWm session.
                            PpkRefused = not Data#data.use_ppk andalso
                                epdg_config:get(ike_ppk_mode, disabled) =:= required,
                            case apn_acceptable(Apn) of
                                true when PpkRefused ->
                                    logger:warning("IKE_AUTH refused: a PPK is required "
                                                   "(RFC 8784) and the UE sent no "
                                                   "USE_PPK IMSI=~p", [IMSI]),
                                    epdg_metrics:inc(ike_ppk_failure_total),
                                    send_ike_notify_and_stop(
                                      MsgId, InFlags, ISPI, RSPI,
                                      ?N_AUTHENTICATION_FAILED,
                                      Data#data{keys_params = KeyParams, ike_keys = Keys,
                                                imsi = IMSI, apn = Apn});
                                false ->
                                    logger:warning("IKE_AUTH APN ~p not allowed on this ePDG "
                                                   "IMSI=~p", [Apn, IMSI]),
                                    epdg_metrics:inc(ike_auth_apn_rejected_total),
                                    send_ike_notify_and_stop(
                                      MsgId, InFlags, ISPI, RSPI, ?N_NO_APN_SUBSCRIPTION,
                                      Data#data{keys_params = KeyParams, ike_keys = Keys,
                                                imsi = IMSI, apn = Apn});
                                true ->
                                %% Build IDr (RFC 7296 §3.5 ID_FQDN=2): the
                                %% ePDG's FQDN per the UE's home PLMN
                                %% (ADR-0045) or the APN, see response_idr/2.
                                IDrPayload = epdg_ikev2_codec:encode_id_payload(
                                               2, response_idr(OwnFqdn, Apn)),

                                %% First EAP message: Request/Identity. Replaced
                                %% once SWm DER/DEA is wired in.
                                EapReq  = epdg_ikev2_codec:encode_eap_request_identity(EapId),
                                EapBin  = epdg_ikev2_codec:encode_eap_payload(EapReq),

                                %% RFC 5998: if the UE offered EAP-only auth, omit
                                %% the certificate and the cert-based AUTH — the UE
                                %% authenticates us via the EAP-AKA' MSK in the final
                                %% exchange. Otherwise sign IDr with our key and send
                                %% the cert (this also avoids needing a private key /
                                %% certificate at all in the EAP-only case).
                                %%
                                %% SPEC-DEVIATION: TS 33.402 §7.2.1 — public-key
                                %% signature authentication with certificates SHALL
                                %% be used to authenticate the ePDG. Honoured only
                                %% when the UE offers N(EAP_ONLY_AUTHENTICATION)
                                %% and EPDG_EAP_ONLY_AUTH is on: RFC 5998 §3
                                %% requires a mutually authenticating, key-
                                %% generating EAP method (EAP-AKA'), and the UE
                                %% then knows it talks to a gateway trusted by its
                                %% home AAA, not necessarily this one (RFC 5998
                                %% §6.2). false restores the TS 33.402 / RFC 7296
                                %% CERT+AUTH path.
                                EapOnly = eap_only_selected(
                                              epdg_config:get(eap_only_auth, true),
                                              InnerPayloads),
                                CertAuth =
                                    case EapOnly of
                                        true ->
                                            none;
                                        false ->
                                            %% ADR-0045: the certificate of the
                                            %% UE's home PLMN, the one its IDr
                                            %% names.
                                            {CertChain, PrivKey} =
                                                ike_certificate_for(
                                                  IMSI, {DefaultChain, DefaultKey}),
                                            %% AUTH over (IKE_SA_INIT_resp | Nonce_i
                                            %% | prf(SK_pr, IDr')).
                                            #{prf := PRF} = KeyParams,
                                            {AuthMethod, Signature} =
                                                epdg_ikev2_crypto:sign_auth_data(
                                                    PRF, IkeSaInitRespBytes, NonceI,
                                                    #{sk_pr => maps:get(sk_pr, Keys),
                                                      id_payload => IDrPayload,
                                                      sig_hashes => PeerSigHashes},
                                                    PrivKey),
                                            {[epdg_ikev2_codec:encode_cert_payload(C)
                                              || C <- CertChain],
                                             epdg_ikev2_codec:encode_auth_payload(
                                                 AuthMethod, Signature)}
                                    end,
                                logger:info("IKE_AUTH first response auth=~s IMSI=~p",
                                            [eap_only_auth_label(EapOnly, InnerPayloads),
                                             IMSI]),
                                InnerChain = build_first_auth_chain(
                                               IDrPayload, EapBin, CertAuth),

                                %% Preserve peer's flag set except we flip Response
                                %% and clear Initiator (we are responder).
                                RespFlags = (InFlags band (bnot 16#08)) bor 16#20,

                                Hdr = #{initiator_spi     => ISPI,
                                        responder_spi     => RSPI,
                                        exchange_type_raw => 35,  %% IKE_AUTH
                                        flags             => RespFlags,
                                        message_id        => MsgId},

                                case encrypt_and_mirror(
                                       KeyParams, Keys, Hdr, InnerChain, Data) of
                                    {ok, RespBytes} ->
                                        catch ike_send(
                                                PeerIP, PeerPort, RespBytes),
                                        logger:info(
                                          "IKE_AUTH response sent (~p bytes) "
                                          "IMSI=~p MsgId=~B",
                                          [byte_size(RespBytes), IMSI, MsgId]),
                                        NewData = Data#data{
                                            keys_params  = KeyParams,
                                            ike_keys     = Keys,
                                            idr_body     = IDrPayload,
                                            idi_body     = IDiBody,
                                            imsi         = IMSI,
                                            apn          = Apn,
                                            ue_nai       = UeNai,
                                            mobike       = Mobike,
                                            eap_next_id  = (EapId + 1) rem 256,
                                            sai2_body    = Sai2Body,
                                            tsi_body     = TsiBody,
                                            tsr_body     = TsrBody,
                                            cp_body      = CpBody,
                                            ike_auth_last_resp = RespBytes,
                                            ike_auth_last_msg_id = MsgId
                                        },
                                        {next_state, ike_auth, NewData};
                                    {error, EErr} ->
                                        logger:warning(
                                          "IKE_AUTH response encrypt failed: ~p",
                                          [EErr]),
                                        {stop, normal, Data}
                                end
                            end
                    end
            end
    end.

prerequisites_ok(#data{shared_secret = <<>>}) -> {error, no_shared_secret};
prerequisites_ok(#data{shared_secret = undefined}) -> {error, no_shared_secret};
prerequisites_ok(#data{nonce_i = undefined}) -> {error, no_nonce_i};
prerequisites_ok(#data{nonce_r = undefined}) -> {error, no_nonce_r};
prerequisites_ok(#data{crypto_suite = undefined}) -> {error, no_suite};
prerequisites_ok(#data{cert_chain = undefined}) -> {error, no_cert};
prerequisites_ok(#data{private_key = undefined}) -> {error, no_priv_key};
prerequisites_ok(#data{ike_sa_init_resp = undefined}) -> {error, no_ike_sa_init_resp};
prerequisites_ok(_) -> ok.

%% Locate the IDi payload in the decrypted inner chain and normalise it to
%% {IdType, IdData, IdBody} where IdBody = IDType(1) | reserved(3) |
%% IdData, i.e. the full payload body (RFC 7296 §2.15 "IDi'"). Returns
%% {undefined, <<>>, <<>>} if absent/unparseable.
extract_idi(Payloads) ->
    case epdg_ikev2_codec:find_payload(idi, Payloads) of
        {ok, #{data := D}} ->
            case epdg_ikev2_codec:decode_id_payload(D) of
                {ok, {T, Raw}} -> {T, Raw, D};
                _              -> {undefined, <<>>, <<>>}
            end;
        _ -> {undefined, <<>>, <<>>}
    end.

%% The APN the UE asks for in the IDr payload of its first IKE_AUTH
%% request (TS 24.302 §7.2.2.1; GSMA IR.51 §4.7.4), as a lower-case APN
%% network identifier, or `default' when the UE asks for the default APN.
%% Handsets send the bare network identifier ("ims", "mms") as ID_FQDN;
%% Android can be configured to send it as ID_KEY_ID instead
%% (CarrierConfigManager KEY_IKE_REMOTE_ID_TYPE_INT), so both are read.
%% Any other ID type (an IP address, a DN) names no APN.
-spec requested_apn([map()], binary()) -> binary() | default.
requested_apn(Payloads, OwnFqdn) ->
    case epdg_ikev2_codec:find_payload(idr, Payloads) of
        {ok, #{data := D}} ->
            case epdg_ikev2_codec:decode_id_payload(D) of
                {ok, {T, Raw}} when T =:= 2; T =:= 11 ->
                    normalise_apn(Raw, OwnFqdn);
                _ ->
                    default
            end;
        _ ->
            default
    end.

%% APN network identifiers are case-insensitive (TS 23.003 §9.1). An APN
%% with the operator identifier appended (".mncNNN.mccNNN.gprs" or the
%% ".apn.epc...3gppnetwork.org" form) is cut back to the network
%% identifier, which is what the HSS, AAA and PGW-C match on. A UE that
%% names the ePDG itself in IDr (a generic IKEv2 client such as
%% strongSwan with the ePDG's FQDN as remote identity) asks for no APN.
-spec normalise_apn(binary(), binary()) -> binary() | default.
normalise_apn(Raw, OwnFqdn) ->
    Apn0 = string:lowercase(string:trim(Raw, trailing, ".")),
    case Apn0 =:= string:lowercase(OwnFqdn)
         orelse binary:match(Apn0, <<"epdg.epc.">>) =:= {0, 9} of
        true ->
            default;
        false ->
            Apn = re:replace(Apn0,
                             <<"\\.(mnc[0-9]{3}\\.mcc[0-9]{3}\\.gprs"
                               "|apn\\.epc\\.mnc[0-9]{3}\\.mcc[0-9]{3}"
                               "\\.3gppnetwork\\.org)$">>,
                             <<>>, [{return, binary}]),
            case Apn of
                <<>> -> default;
                _    -> Apn
            end
    end.

%% Whether this ePDG serves a PDN connection to Apn. EPDG_ALLOWED_APNS
%% (empty = all) is a local gate; the subscriber's own APNs are
%% authorised by the HSS (apn_list_swx) when the PGW-C asks the AAA over
%% S6b.
%% SPEC-DEVIATION: TS 24.302 §7.2.5 -- emergency sessions over SWu
%% ("EMERGENCY" in IDr) are not supported; the request is refused like an
%% APN that is not allowed.
-spec apn_acceptable(binary()) -> boolean().
apn_acceptable(<<"emergency">>) ->
    false;
apn_acceptable(Apn) ->
    epdg_config:apn_allowed(Apn, epdg_config:get(allowed_apns, [])).

%% Identity in the IKE_AUTH response IDr (EPDG_RESPONSE_IDR).
%% SPEC-DEVIATION: TS 24.302 §7.4.1 -- the ePDG shall return the APN in
%% IDr. The default `fqdn' returns the ePDG's FQDN instead, which is what
%% UEs in the field have accepted so far; `apn' is the conformant setting,
%% to be enabled once the devices in use are known to accept it.
-spec response_idr(binary(), binary()) -> binary().
response_idr(OwnFqdn, Apn) ->
    case epdg_config:get(response_idr, fqdn) of
        apn -> Apn;
        _   -> OwnFqdn
    end.

%% Extract IMSI from a 3GPP permanent identity NAI of the form
%%   <d><IMSI>@nai.epc.mnc<MNC>.mcc<MCC>.3gppnetwork.org
%% (TS 23.003 §19.3.2), where the leading digit names the EAP method: "0"
%% for EAP-AKA, "6" for EAP-AKA'. Only "0" used to be accepted, so an
%% EAP-AKA' UE authenticated fine and was then handed to the PGW without an
%% IMSI. Tolerates pseudonym / re-auth forms by returning undefined if the
%% user-part doesn't match an IMSI pattern.
parse_imsi_from_nai(<<>>) -> undefined;
parse_imsi_from_nai(Nai) when is_binary(Nai) ->
    case binary:split(Nai, <<"@">>) of
        [<<Method, Digits/binary>>, _Realm] when Method =:= $0; Method =:= $6 ->
            case is_all_digits(Digits) of
                true  -> Digits;
                false -> undefined
            end;
        _ -> undefined
    end.

is_all_digits(<<>>) -> false;
is_all_digits(B)    -> is_all_digits_acc(B).
is_all_digits_acc(<<>>) -> true;
is_all_digits_acc(<<C, Rest/binary>>) when C >= $0, C =< $9 ->
    is_all_digits_acc(Rest);
is_all_digits_acc(_) -> false.

%%====================================================================
%% Plaintext IKEv2 trace mirror (epdg_ikev2_trace)
%%
%% From IKE_AUTH onwards every message is SK-protected, so an interface
%% capture on SWu shows only opaque frames. These helpers hand the
%% *decrypted* payload chain to the trace mirror, tagged with the IMSI /
%% APN / SWm session this FSM already knows, so a consumer does not have
%% to re-correlate anything. Off unless EPDG_IKE_TRACE_ENABLE is set; see
%% the README section "Plaintext IKEv2 tracing".
%%====================================================================

%% Mirror an inbound message. `Decoded' is the map returned by
%% epdg_ikev2_crypto:decode_encrypted_message/4; it carries the
%% decrypted plaintext and its first inner payload type.
mirror_in(Header, Decoded, #data{peer_ip = PeerIP, peer_port = PeerPort} = Data) ->
    case epdg_ikev2_trace:enabled() of
        false ->
            ok;
        true ->
            epdg_ikev2_trace:mirror(
              #{dir         => in,
                peer_ip     => PeerIP,
                peer_port   => PeerPort,
                header      => Header,
                first_inner => maps:get(first_inner, Decoded, 0),
                inner       => maps:get(plaintext, Decoded, <<>>),
                meta        => trace_meta(Data)})
    end.

%% Mirror an outbound message from the payload chain we are about to
%% encrypt. `Hdr' is the same header map handed to the encoder, so the
%% mirrored message carries the real SPIs, exchange type and message id.
mirror_out(Hdr, InnerChain,
           #data{peer_ip = PeerIP, peer_port = PeerPort} = Data) ->
    case epdg_ikev2_trace:enabled() of
        false ->
            ok;
        true ->
            {FirstInner, Inner} = epdg_ikev2_codec:encode_payloads(InnerChain),
            epdg_ikev2_trace:mirror(
              #{dir         => out,
                peer_ip     => PeerIP,
                peer_port   => PeerPort,
                header      => Hdr,
                first_inner => FirstInner,
                inner       => Inner,
                meta        => trace_meta(Data)})
    end.

trace_meta(#data{imsi = IMSI, apn = APN, ue_nai = NAI,
                 swm_session_id = SessionId}) ->
    #{imsi           => IMSI,
      apn            => APN,
      ue_nai         => NAI,
      swm_session_id => SessionId}.

%% Single outbound chokepoint: encrypt a response and mirror its
%% plaintext. Every SK-protected message this FSM sends goes through
%% here, so a newly added exchange cannot silently drop out of the trace.
%% Only successful encodes are mirrored — a failed encrypt never reached
%% the UE, and showing it as sent would be a lie.
encrypt_and_mirror(KeyParams, Keys, Hdr, InnerChain, Data) ->
    case epdg_ikev2_crypto:encode_encrypted_message(
           KeyParams, Keys, responder, Hdr, InnerChain) of
        {ok, Bytes} = Ok ->
            mirror_out(Hdr, InnerChain, Data),
            maybe_fragment(KeyParams, Keys, Hdr, InnerChain, Bytes, Data),
            Ok;
        {error, _} = Err ->
            Err
    end.

%%====================================================================
%% IKEv2 message fragmentation (RFC 7383)
%%====================================================================

%% Outbound. A message that would not fit the configured MTU is also
%% encoded as fragments when the UE supports them. The callers keep
%% handling the unfragmented message (they send it, cache it for
%% retransmission and log its size); ike_send/3 sends the fragments in its
%% place. The fragments are kept in the process dictionary under the
%% message itself, because the callers pass that binary on and not the
%% session data.
maybe_fragment(KeyParams, Keys, Hdr, InnerChain, Bytes,
               #data{frag_supported = true, peer_ip = PeerIP, imsi = IMSI}) ->
    MaxLen = max_ike_message_len(PeerIP),
    case byte_size(Bytes) > MaxLen of
        true ->
            {FirstInner, Inner} = epdg_ikev2_codec:encode_payloads(InnerChain),
            case epdg_ikev2_crypto:encode_fragments(
                   KeyParams, Keys, responder, Hdr, FirstInner, Inner, MaxLen) of
                {ok, Fragments} ->
                    remember_fragments(Bytes, Fragments),
                    epdg_metrics:inc(ike_messages_fragmented_total),
                    logger:info("IKE message of ~B bytes goes out as ~B "
                                "fragments msg_id=~B IMSI=~p",
                                [byte_size(Bytes), length(Fragments),
                                 maps:get(message_id, Hdr), IMSI]);
                {error, Reason} ->
                    logger:warning("IKE message of ~B bytes not fragmented: "
                                   "~p IMSI=~p", [byte_size(Bytes), Reason, IMSI])
            end;
        false ->
            ok
    end;
maybe_fragment(_KeyParams, _Keys, _Hdr, _InnerChain, _Bytes, _Data) ->
    ok.

%% Largest IKE message whose IP datagram stays within the fragment MTU: the
%% IP and UDP headers and the non-ESP marker of port 4500 (RFC 3948) go off.
max_ike_message_len(PeerIP) ->
    IpHdr = case PeerIP of
        {_, _, _, _, _, _, _, _} -> 40;
        _ -> 20
    end,
    epdg_config:get(ike_fragment_mtu, 1280) - IpHdr - 8 - 4.

remember_fragments(Bytes, Fragments) ->
    Known = case get(ike_fragment_keys) of
        undefined -> [];
        L -> L
    end,
    {Keep, Drop} = case length(Known) >= ?FRAGMENT_CACHE_SIZE of
        true  -> lists:split(?FRAGMENT_CACHE_SIZE - 1, Known);
        false -> {Known, []}
    end,
    [erase({ike_fragments, Old}) || Old <- Drop],
    put({ike_fragments, Bytes}, Fragments),
    put(ike_fragment_keys, [Bytes | Keep]),
    ok.

%% Send an SK-protected message, as its fragments if maybe_fragment/6 made
%% some. A retransmission of the cached message takes the same way.
ike_send(IP, Port, Msg) ->
    case get({ike_fragments, Msg}) of
        undefined ->
            epdg_ikev2_listener:send(IP, Port, Msg);
        Fragments ->
            lists:foldl(fun(Fragment, _) ->
                                epdg_ikev2_listener:send(IP, Port, Fragment)
                        end, ok, Fragments)
    end.

%% IKE_SA_INIT and other unprotected messages: never fragmented.
ike_send(IP, Port, LocalPort, Msg) ->
    epdg_ikev2_listener:send(IP, Port, LocalPort, Msg).

%% Inbound: one Encrypted Fragment message of the UE. Each fragment is
%% verified and decrypted on its own; when the last one is in, the request
%% is handed to the state machine as an ordinary SK-protected message, so
%% every handler, the retransmission checks and the trace see one message.
handle_fragment(#{message_id := MsgId, exchange_type_raw := ExType} = Header,
                RawData, FromPort,
                #data{frag_supported = true, peer_ip = PeerIP} = Data) ->
    case fragment_keys(Data) of
        undefined ->
            {keep_state, Data};
        {KeyParams, Keys} ->
            case epdg_ikev2_crypto:decode_fragment(
                   KeyParams, Keys, initiator, RawData) of
                {error, Reason} ->
                    epdg_metrics:inc(ike_fragments_dropped_total),
                    logger:notice("IKE fragment dropped: ~p peer=~p msg_id=~B",
                                  [Reason, PeerIP, MsgId]),
                    {keep_state, Data};
                {ok, #{frag_num := N, total := Total,
                       next_payload := NextPl, data := Chunk}} ->
                    epdg_metrics:inc(ike_fragments_received_total),
                    accept_fragment(MsgId, ExType, N, Total, NextPl, Chunk,
                                    Header, FromPort, KeyParams, Keys, Data)
            end
    end;
handle_fragment(#{message_id := MsgId}, _RawData, _FromPort,
                #data{peer_ip = PeerIP} = Data) ->
    %% RFC 7383 section 2.3: not negotiated, so not accepted.
    epdg_metrics:inc(ike_fragments_dropped_total),
    logger:notice("IKE fragment dropped: fragmentation not negotiated "
                  "peer=~p msg_id=~B", [PeerIP, MsgId]),
    {keep_state, Data}.

%% RFC 7383 section 2.6.1: a fragment of the request that was reassembled
%% last is a retransmission; only its fragment 1 triggers the answer, so a
%% retransmitted request is answered once and not once per fragment.
accept_fragment(MsgId, ExType, 1, _Total, _NextPl, _Chunk, _Header, FromPort,
                _KeyParams, _Keys,
                #data{frag_done = {MsgId, ExType, DoneHeader, DoneMsg}} = Data) ->
    {keep_state, Data,
     [{next_event, cast, {ikev2, DoneHeader, DoneMsg, FromPort}}]};
accept_fragment(MsgId, ExType, _N, _Total, _NextPl, _Chunk, _Header, _FromPort,
                _KeyParams, _Keys,
                #data{frag_done = {MsgId, ExType, _, _}} = Data) ->
    {keep_state, Data};
accept_fragment(MsgId, ExType, N, Total, NextPl, Chunk, Header, FromPort,
                KeyParams, Keys, #data{frag_rx = Rx, imsi = IMSI} = Data) ->
    case fragment_add(Rx, MsgId, ExType, N, Total, NextPl, Chunk) of
        ignore ->
            {keep_state, Data};
        {more, Rx1} ->
            {keep_state, Data#data{frag_rx = Rx1}};
        {complete, FirstInner, Inner} ->
            %% The same request as the UE would have sent it unfragmented,
            %% protected with the UE's keys.
            SkHdr = maps:with([initiator_spi, responder_spi, exchange_type_raw,
                               flags, message_id], Header),
            {ok, Msg} = epdg_ikev2_crypto:encode_encrypted_inner(
                          KeyParams, Keys, initiator, SkHdr, FirstInner, Inner),
            {ok, MsgHeader0} = epdg_ikev2_codec:decode_header(Msg),
            MsgHeader = maps:merge(
                          MsgHeader0,
                          maps:with([from_ip, from_port, local_port], Header)),
            epdg_metrics:inc(ike_messages_reassembled_total),
            logger:info("IKE request reassembled from ~B fragments (~B bytes) "
                        "msg_id=~B IMSI=~p",
                        [Total, byte_size(Inner), MsgId, IMSI]),
            {keep_state,
             Data#data{frag_rx = undefined,
                       frag_done = {MsgId, ExType, MsgHeader, Msg}},
             [{next_event, cast, {ikev2, MsgHeader, Msg, FromPort}}]}
    end.

%% Add one verified fragment to the request under reassembly (RFC 7383
%% section 2.6). Rx is undefined or
%% #{msg_id, ex_type, total, first_inner, bytes, parts => #{N => Chunk}}.
-spec fragment_add(map() | undefined, non_neg_integer(), non_neg_integer(),
                   pos_integer(), pos_integer(), non_neg_integer(), binary()) ->
          ignore | {more, map()} | {complete, non_neg_integer(), binary()}.
fragment_add(_Rx, _MsgId, _ExType, _N, Total, _NextPl, _Chunk)
  when Total > ?MAX_RX_FRAGMENTS ->
    ignore;
fragment_add(#{msg_id := MsgId, ex_type := ExType, total := Total} = Rx,
             MsgId, ExType, N, Total, NextPl, Chunk) ->
    #{parts := Parts, bytes := Bytes, first_inner := First0} = Rx,
    case maps:is_key(N, Parts) of
        true ->
            %% A duplicate: the first copy stays.
            {more, Rx};
        false when Bytes + byte_size(Chunk) > ?MAX_REASSEMBLED_BYTES ->
            ignore;
        false ->
            Parts1 = Parts#{N => Chunk},
            First = case N of 1 -> NextPl; _ -> First0 end,
            case map_size(Parts1) of
                Total ->
                    Inner = iolist_to_binary(
                              [maps:get(I, Parts1) || I <- lists:seq(1, Total)]),
                    {complete, First, Inner};
                _ ->
                    {more, Rx#{parts := Parts1, first_inner := First,
                               bytes := Bytes + byte_size(Chunk)}}
            end
    end;
fragment_add(#{msg_id := MsgId, ex_type := ExType, total := Known},
             MsgId, ExType, _N, Total, _NextPl, _Chunk) when Total < Known ->
    %% Fewer Total Fragments than already seen: an older attempt of the
    %% sender with a larger fragment size.
    ignore;
fragment_add(#{msg_id := Known}, MsgId, _ExType, _N, _Total, _NextPl, _Chunk)
  when MsgId < Known ->
    ignore;
fragment_add(_Rx, MsgId, ExType, N, Total, NextPl, Chunk) ->
    %% The first fragment of a request, of a newer request, or of the same
    %% request sent again in more (smaller) fragments: start over.
    fragment_add(#{msg_id => MsgId, ex_type => ExType, total => Total,
                   first_inner => 0, bytes => 0, parts => #{}},
                 MsgId, ExType, N, Total, NextPl, Chunk).

%% Keys for the UE's fragments. Before the first IKE_AUTH request is
%% handled the session has none yet: they follow from IKE_SA_INIT alone
%% (RFC 7296 section 2.14), as in handle_ike_auth_request/3.
fragment_keys(#data{keys_params = KeyParams, ike_keys = Keys})
  when KeyParams =/= undefined, Keys =/= undefined ->
    {KeyParams, Keys};
fragment_keys(#data{crypto_suite = Suite, shared_secret = SharedSecret,
                    nonce_i = NonceI, nonce_r = NonceR,
                    initiator_spi = ISPI, responder_spi = RSPI})
  when Suite =/= undefined, is_binary(SharedSecret), SharedSecret =/= <<>>,
       is_binary(NonceI), is_binary(NonceR) ->
    case epdg_ikev2_codec:keys_params_for_suite(Suite) of
        {ok, KeyParams} ->
            Keys = epdg_ikev2_crypto:derive_ike_keys(
                     SharedSecret, NonceI, NonceR,
                     KeyParams#{spi_i => <<ISPI:64>>, spi_r => <<RSPI:64>>}),
            {KeyParams, Keys};
        {error, _} ->
            undefined
    end;
fragment_keys(_Data) ->
    undefined.

%%====================================================================
%% IKE_AUTH EAP continuation
%%====================================================================

%% Continuation IKE_AUTH exchanges carry the UE's EAP response inside an
%% SK payload (RFC 7296 §2.16). We decrypt, extract the EAP packet, and
%% relay it via Diameter-EAP-Request (SWm, TS 29.273 clause 7) toward the
%% 3GPP AAA server. The DEA brings back the next EAP packet — typically
%% EAP-Request/AKA'-Challenge on the first round, then Success/Failure —
%% which we wrap into a fresh SK and send back to the UE.
%%
%% The IKE FSM stays in state `ike_auth' across every EAP round, only
%% transitioning once the UE sends its final AUTH (handled in the
%% post-EAP-Success branch, currently logged and awaiting the CP/SAr2
%% phase of the tunnel bring-up).
handle_ike_auth_eap(Header, RawData,
                    #data{keys_params = KeyParams, ike_keys = Keys,
                          initiator_spi = ISPI, responder_spi = RSPI,
                          peer_ip = PeerIP, peer_port = PeerPort} = Data) ->
    #{message_id := MsgId, flags := InFlags} = Header,

    case {KeyParams, Keys} of
        {undefined, _} ->
            logger:warning("IKE_AUTH(cont): no key params, dropping "
                           "peer=~p:~p MsgId=~B", [PeerIP, PeerPort, MsgId]),
            {stop, normal, Data};
        {_, undefined} ->
            logger:warning("IKE_AUTH(cont): no IKE keys, dropping "
                           "peer=~p:~p MsgId=~B", [PeerIP, PeerPort, MsgId]),
            {stop, normal, Data};
        {_, _} ->
            case epdg_ikev2_crypto:decode_encrypted_message(
                   KeyParams, Keys, initiator, RawData) of
                {error, DErr} ->
                    logger:warning("IKE_AUTH(cont): decrypt failed: ~p "
                                   "peer=~p:~p MsgId=~B",
                                   [DErr, PeerIP, PeerPort, MsgId]),
                    {stop, normal, Data};
                {ok, #{payloads := InnerPayloads} = Decoded} ->
                    mirror_in(Header, Decoded, Data),
                    dispatch_ike_auth_cont(MsgId, InFlags, InnerPayloads,
                                           ISPI, RSPI,
                                           note_device_identity(InnerPayloads, Data))
            end
    end.

%% Branch on whether this inner chain carries an AUTH payload (UE proving
%% MSK knowledge after EAP-Success, RFC 7296 §2.16) or an EAP response
%% (another round of EAP-AKA' being relayed via SWm).
dispatch_ike_auth_cont(MsgId, InFlags, InnerPayloads, ISPI, RSPI,
                       #data{eap_done = true} = Data) ->
    case epdg_ikev2_codec:find_payload(auth, InnerPayloads) of
        {ok, #{data := AuthRaw}} ->
            handle_post_eap_auth(MsgId, InFlags, AuthRaw, InnerPayloads,
                                 ISPI, RSPI, Data);
        _ ->
            logger:warning("IKE_AUTH(cont): post-EAP-Success message without "
                           "AUTH payload; ignoring MsgId=~B", [MsgId]),
            {keep_state, Data}
    end;
dispatch_ike_auth_cont(MsgId, InFlags, InnerPayloads, ISPI, RSPI,
                       #data{} = Data) ->
    PayloadTypes = [maps:get(type, P) || P <- InnerPayloads],
    logger:info("IKE_AUTH(cont) decrypted MsgId=~B payloads=~p",
                [MsgId, PayloadTypes]),
    EapBytes = case epdg_ikev2_codec:find_payload(eap, InnerPayloads) of
        {ok, #{data := EB}} -> EB;
        _ -> <<>>
    end,
    log_eap_packet(EapBytes),
    case EapBytes of
        <<>> ->
            logger:warning("IKE_AUTH(cont): no EAP payload in inner chain; "
                           "ignoring MsgId=~B", [MsgId]),
            {keep_state, Data};
        _ ->
            relay_eap_via_swm(MsgId, InFlags, EapBytes, ISPI, RSPI, Data)
    end.

%% Relay an EAP packet through SWm (DER/DEA) and act on the AAA server's
%% response. Returns a gen_statem transition tuple.
relay_eap_via_swm(MsgId, InFlags, EapBytes, ISPI, RSPI,
                  #data{imsi = IMSI, ue_nai = UeNai,
                        peer_ip = PeerIP, peer_port = _PeerPort,
                        swm_session_id = SessionId0,
                        swm_dest_host  = DestHost0} = Data) ->
    SessionId = case SessionId0 of
        undefined -> epdg_diameter_swm:new_session_id();
        S         -> S
    end,
    Base = #{session_id  => SessionId,
             user_name   => pick_user_name(UeNai, IMSI),
             eap_payload => EapBytes,
             apn         => session_apn(Data)},
    %% TS 29.273 §9.2.3.1.1: carry the UE's local (outer) IP address as
    %% seen on the SWu socket in the SWm DER so the AAA can record where
    %% the subscriber attached from. This is the public/NAT'd source
    %% address of the UE on the untrusted access (the AAA never otherwise
    %% sees it — only the ePDG terminates the IKEv2/IPsec tunnel).
    Base1 = maybe_put_ue_local_ip(Base, PeerIP),
    DERArgs = case DestHost0 of
        undefined -> Base1;
        DH        -> Base1#{destination_host => DH}
    end,
    logger:notice("SWm DER send session_id=~s eap_len=~B IMSI=~p dest_host=~p",
                  [SessionId, byte_size(EapBytes), IMSI, DestHost0]),
    case epdg_diameter_swm:diameter_eap_request(DERArgs) of
        {ok, #{result_code := RC} = Dea} ->
            DestHost1 = pick_dest_host(DestHost0, Dea),
            logger:notice("SWm DEA recv session_id=~s result_code=~B "
                          "eap_out_len=~B msk_len=~B origin_host=~p",
                          [SessionId, RC,
                           iolist_size(maps:get(eap_payload, Dea, <<>>)),
                           msk_len(maps:get(msk, Dea, undefined)),
                           maps:get(origin_host, Dea, undefined)]),
            handle_dea(RC, Dea, MsgId, InFlags, ISPI, RSPI,
                       Data#data{swm_session_id = SessionId,
                                 swm_dest_host  = DestHost1});
        {error, Reason} ->
            logger:warning("SWm DER failed: ~p session_id=~s IMSI=~p",
                           [Reason, SessionId, IMSI]),
            send_eap_failure_and_stop(MsgId, InFlags, ISPI, RSPI,
                                      Data#data{swm_session_id = SessionId})
    end.

%% Once we have anchored the session to an AAA, keep that Origin-Host
%% even if a later DEA omits it. If we have none yet, take the first
%% non-empty Origin-Host we see (RFC 6733 §6.8).
pick_dest_host(Current, Dea) ->
    case maps:get(origin_host, Dea, undefined) of
        OH when is_binary(OH), byte_size(OH) > 0 -> OH;
        _ -> Current
    end.

%% DIAMETER_MULTI_ROUND_AUTH (1001): another EAP round.
handle_dea(1001, #{eap_payload := EapOut}, MsgId, InFlags, ISPI, RSPI, Data)
  when is_binary(EapOut), byte_size(EapOut) >= 4 ->
    Data1 = send_eap_to_ue(EapOut, MsgId, InFlags, ISPI, RSPI, Data),
    {keep_state, Data1};
%% DIAMETER_SUCCESS (2001): EAP has completed; DEA carries EAP-Success and
%% the MSK for computing the final IKE AUTH.
handle_dea(2001, #{eap_payload := EapOut, msk := MSK}, MsgId, InFlags,
           ISPI, RSPI, Data)
  when is_binary(EapOut), byte_size(EapOut) >= 4,
       is_binary(MSK),    byte_size(MSK)    >= 32 ->
    logger:notice("SWm auth SUCCESS: MSK=~B bytes delivered", [byte_size(MSK)]),
    Data1 = send_eap_to_ue(EapOut, MsgId, InFlags, ISPI, RSPI, Data),
    {keep_state, Data1#data{eap_msk = MSK, eap_done = true}};
%% Failure codes or missing/short AVPs in the DEA.
handle_dea(RC, Dea, MsgId, InFlags, ISPI, RSPI, Data) ->
    EapOut = case maps:get(eap_payload, Dea, <<>>) of
        B when is_binary(B), byte_size(B) >= 4 -> B;
        _ -> build_eap_failure_for(Data)
    end,
    logger:warning("SWm auth FAILURE result_code=~B - sending EAP-Failure", [RC]),
    Data1 = send_eap_to_ue(EapOut, MsgId, InFlags, ISPI, RSPI, Data),
    {stop, normal, Data1}.

%% Final IKE_AUTH message post-EAP-Success (TS 33.402 §7.2.2 steps
%% 14-17): the UE sends its own AUTH over the MSK. We verify it,
%% request an S2b PDN connection from the PGW, install the kernel
%% ESP SAs for the negotiated child SA, then answer with
%%   IDr | AUTH | CFG_REPLY | SAr2 | TSi | TSr
%% and transition to `established`.
handle_post_eap_auth(MsgId, InFlags, AuthRaw, InnerPayloads,
                     ISPI, RSPI,
                     #data{eap_msk = MSK,
                           keys_params = KeyParams,
                           ike_keys = Keys,
                           nonce_r = NonceR, nonce_i = NonceI,
                           ike_sa_init_req = IkeSaInitReqBytes,
                           ike_sa_init_resp = IkeSaInitRespBytes,
                           idi_body = IDiBody,
                           idr_body = IDrBody,
                           imsi = IMSI, ue_nai = UeNai,
                           peer_ip = PeerIP, peer_port = PeerPort,
                           apn = Apn0} = Data0) ->
    logger:notice("IKE_AUTH(cont) post-EAP-Success AUTH received "
                  "(~B bytes) IMSI=~p", [byte_size(AuthRaw), IMSI]),

    #{prf := PRF} = KeyParams,
    {_AuthMethod, PeerAuth} = case epdg_ikev2_codec:decode_auth_payload(AuthRaw) of
        {ok, Pair} -> Pair;
        _ -> {0, <<>>}
    end,

    %% RFC 8784 §3: with EAP the UE names its PPK in this last request.
    %% The PPK changes SK_pi (the AUTH just received), SK_pr (our AUTH)
    %% and SK_d (the Child SA keys); everything after this point reads
    %% the keys from #data.
    Decision =
        case Data0#data.ppk_id of
            undefined ->
                ppk_decide(epdg_config:get(ike_ppk_mode, disabled),
                           Data0#data.use_ppk,
                           notify_data(?N_PPK_IDENTITY, InnerPayloads),
                           notify_data(?N_NO_PPK_AUTH, InnerPayloads),
                           fun epdg_ppk_store:lookup/1);
            _AlreadyMixed ->
                %% This request was processed before (the PPK is in the
                %% keys). A QKD key is delivered once, so never ask again.
                standard
        end,
    {AuthToCheck, Data1} =
        case Decision of
            {ppk, PpkId, PPK} ->
                ppk_weak_suite(KeyParams) andalso
                    logger:warning("PPK used with an IKE suite below 256 bits "
                                   "(RFC 8784 section 6) IMSI=~p", [IMSI]),
                {PeerAuth,
                 Data0#data{ike_keys = epdg_ikev2_crypto:apply_ppk(PRF, PPK, Keys),
                            ppk_id = PpkId}};
            standard ->
                {PeerAuth, Data0};
            {fallback, NoPpkAuth} ->
                %% N(NO_PPK_AUTH) carries the AUTH data computed with SK_pi'.
                {NoPpkAuth, Data0};
            {reject, _} ->
                {<<>>, Data0}
        end,

    case reject_reason(Decision) =:= not_rejected andalso
         epdg_ikev2_crypto:verify_initiator_psk_auth(
           PRF, MSK, IkeSaInitReqBytes, NonceR,
           maps:get(sk_pi, Data1#data.ike_keys), IDiBody, AuthToCheck) of
        false ->
            logger:warning("IKE_AUTH AUTH verify failed IMSI=~p "
                           "auth_len=~B ppk=~p",
                           [IMSI, byte_size(PeerAuth), ppk_log(Decision)]),
            Data0#data.use_ppk andalso epdg_metrics:inc(ike_ppk_failure_total),
            %% Answer with the keys the request was decrypted with.
            send_ike_notify_and_stop(MsgId, InFlags, ISPI, RSPI,
                                     ?N_AUTHENTICATION_FAILED, Data0);
        true ->
            logger:info("IKE_AUTH AUTH verified (MSK-based, RFC 5998) ppk=~p",
                        [ppk_log(Decision)]),
            case Decision of
                {ppk, _, _}   -> epdg_metrics:inc(ike_ppk_used_total);
                {fallback, _} -> epdg_metrics:inc(ike_ppk_fallback_total);
                standard      -> ok
            end,
            Apn = case Apn0 of undefined -> default_apn(); A -> A end,
            proceed_with_s2b(MsgId, InFlags, ISPI, RSPI,
                              InnerPayloads, UeNai, IMSI, IDrBody,
                              NonceI, NonceR,
                              IkeSaInitRespBytes, Apn,
                              PeerIP, PeerPort, Data1#data{apn = Apn})
    end.

%% RFC 8784 §3, IKE_SA_INIT: USE_PPK is exchanged when the UE sent it
%% and this ePDG is configured for PPKs.
-spec ppk_offer(boolean(), disabled | optional | required) -> boolean().
ppk_offer(true, Mode) when Mode =/= disabled -> true;
ppk_offer(_UeSentUsePpk, _Mode)              -> false.

%% RFC 8784 §3 table 1, the responder's choice in the IKE_AUTH request
%% that carries the UE's AUTH. Lookup is epdg_ppk_store:lookup/1.
%%   {ppk, Id, PPK}  mix the PPK in; no fallback even if NO_PPK_AUTH came
%%   standard        plain RFC 7296
%%   {fallback, A}   the PPK is unknown here, PPKs are optional and the
%%                   UE sent NO_PPK_AUTH: check A instead of AUTH
%%   {reject, Why}   AUTHENTICATION_FAILED
%% One row is ours (ADR-0070): a PPK that exists but cannot be fetched
%% (KME fault, bad key) rejects even with NO_PPK_AUTH, so that an outage
%% cannot quietly produce tunnels without a PPK.
-spec ppk_decide(disabled | optional | required, boolean(),
                 binary() | undefined, binary() | undefined,
                 fun((binary()) -> {ok, binary()} | not_found | {error, term()})) ->
          {ppk, binary(), binary()} | standard | {fallback, binary()} |
          {reject, term()}.
ppk_decide(required, false, _PpkId, _NoPpkAuth, _Lookup) ->
    {reject, use_ppk_not_exchanged};
ppk_decide(_Mode, false, _PpkId, _NoPpkAuth, _Lookup) ->
    standard;
ppk_decide(_Mode, true, undefined, _NoPpkAuth, _Lookup) ->
    {reject, ppk_identity_missing};
ppk_decide(Mode, true, PpkId, NoPpkAuth, Lookup) ->
    case Lookup(PpkId) of
        {ok, PPK} ->
            {ppk, PpkId, PPK};
        not_found when Mode =:= optional, is_binary(NoPpkAuth) ->
            {fallback, NoPpkAuth};
        not_found ->
            {reject, unknown_ppk_id};
        {error, Reason} ->
            {reject, {ppk_unavailable, Reason}}
    end.

reject_reason({reject, Reason}) -> Reason;
reject_reason(_)                -> not_rejected.

ppk_log({ppk, <<_Type, Id/binary>>, _PPK}) -> {used, Id};
ppk_log({ppk, _, _})                       -> used;
ppk_log({fallback, _})                     -> fallback_no_ppk_auth;
ppk_log(standard)                          -> none;
ppk_log({reject, Reason})                  -> {rejected, Reason}.

%% RFC 8784 §6: a PPK does not help an SA whose own algorithms have
%% less than 256 bits of key.
-spec ppk_weak_suite(map()) -> boolean().
ppk_weak_suite(#{prf := PRF} = KeyParams) ->
    lists:member(PRF, [sha, aes128_xcbc]) orelse
        maps:get(enc_key_len, KeyParams, 0) < 32.

%% Notification data of the first notify of this type, or undefined.
%% The notify body is <<ProtocolId:8, SPISize:8, Type:16, SPI, Data>>.
-spec notify_data(non_neg_integer(), [map()]) -> binary() | undefined.
notify_data(NotifyType, Payloads) ->
    case [D || #{type := notify,
                 data := <<_Proto:8, SPISize:8, T:16, _:SPISize/binary,
                           D/binary>>} <- Payloads,
               T =:= NotifyType] of
        [Data | _] -> Data;
        []         -> undefined
    end.

%% IKE_AUTH error notify for a rejected S2b Create Session (TS 24.302
%% §7.4.1 maps the AAA's refusal of an APN to private notify types).
%% Cause 93 "APN access denied - no subscription" -> NO_APN_SUBSCRIPTION;
%% 125 "UE not authorised by OCS or external AAA server" (what the PGW-C
%% answers when S6b refuses the APN, or the OCS the subscriber) ->
%% AUTHORIZATION_REJECTED. Anything else stays NO_ADDITIONAL_SAS as before.
-spec csr_reject_notify(integer()) -> non_neg_integer().
csr_reject_notify(93)     -> ?N_NO_APN_SUBSCRIPTION;
csr_reject_notify(125)    -> ?N_AUTHORIZATION_REJECTED;
csr_reject_notify(_Cause) -> 37.  %% NO_ADDITIONAL_SAS

default_apn() ->
    string:lowercase(list_to_binary(epdg_config:get(default_apn, "ims"))).

%% APN of this session: the one the UE asked for in IDr, or the default
%% for a session that was created before the APN was taken from IDr.
session_apn(#data{apn = undefined}) -> default_apn();
session_apn(#data{apn = Apn})       -> Apn.

%% Only attach UE-Local-IP-Address when we actually have the UE's outer
%% address (always true once the IKE_SA_INIT was received, but the guard
%% keeps the DER well-formed if it is ever called earlier).
maybe_put_ue_local_ip(Map, IP) when is_tuple(IP) -> Map#{ue_local_ip => IP};
maybe_put_ue_local_ip(Map, _)                    -> Map.

%% Build the read-only JSON-friendly snapshot returned by get_info/1.
%% `peer_ip'/`peer_port' are the UE's real outer source address on SWu.
session_info(State, #data{peer_ip = PeerIP, peer_port = PeerPort,
                          imsi = IMSI, imei = Imei, apn = Apn, ue_nai = UeNai,
                          responder_spi = RSPI, initiator_spi = ISPI,
                          ue_inner_ip = InnerIP, ue_inner_ip6 = InnerIP6,
                          mobike = Mobike, ppk_id = PpkId,
                          tunnel_id = TunnelId,
                          swm_session_id = SwmSessionId}) ->
    #{state          => State,
      imsi           => null_or_bin(IMSI),
      imei           => null_or_bin(Imei),
      nai            => null_or_bin(UeNai),
      apn            => null_or_bin(Apn),
      peer_ip        => fmt_addr(PeerIP),
      peer_port      => null_or_int(PeerPort),
      ue_inner_ip    => fmt_addr(InnerIP),
      ue_inner_ipv6  => fmt_addr(InnerIP6),
      mobike         => Mobike =:= true,
      %% RFC 8784: the SA's keys contain a post-quantum preshared key.
      ppk            => PpkId =/= undefined,
      responder_spi  => fmt_spi(RSPI),
      initiator_spi  => fmt_spi(ISPI),
      %% The responder SPI the tunnel came up with; an IKE SA rekey
      %% changes responder_spi and initiator_spi, not this.
      tunnel_id      => fmt_spi(case TunnelId of
                                    undefined -> RSPI;
                                    _ -> TunnelId
                                end),
      swm_session_id => null_or_bin(SwmSessionId)}.

fmt_addr(IP) when is_tuple(IP) -> list_to_binary(inet:ntoa(IP));
fmt_addr(_)                    -> null.

fmt_spi(SPI) when is_integer(SPI) ->
    list_to_binary(io_lib:format("~16.16.0b", [SPI]));
fmt_spi(_) -> null.

null_or_bin(B) when is_binary(B) -> B;
null_or_bin(L) when is_list(L)   -> list_to_binary(L);
null_or_bin(_)                   -> null.

null_or_int(N) when is_integer(N) -> N;
null_or_int(_)                    -> null.

%%--------------------------------------------------------------------
%% Request an S2b PDN connection, set up the child SA, then send the
%% final IKE_AUTH response.
%%--------------------------------------------------------------------

%% No IMSI, no PDN connection: the IMSI is a mandatory IE of the S2b
%% Create Session Request (TS 29.274 §7.2.1), and a request without it once
%% aborted the PGW-C, taking every subscriber's session with it. An identity
%% we cannot map to an IMSI (pseudonym, unknown method digit) ends here.
proceed_with_s2b(MsgId, InFlags, ISPI, RSPI,
                 _InnerPayloads, UeNai, IMSI, _IDrBody,
                 _NonceI, _NonceR,
                 _IkeSaInitRespBytes, _Apn,
                 _PeerIP, _PeerPort, Data0)
  when not is_binary(IMSI); IMSI =:= <<>> ->
    logger:warning("No IMSI in identity ~p: not creating an S2b session", [UeNai]),
    send_ike_notify_and_stop(MsgId, InFlags, ISPI, RSPI,
                             24, Data0); %% AUTHENTICATION_FAILED
proceed_with_s2b(MsgId, InFlags, ISPI, RSPI,
                 InnerPayloads, _UeNai, IMSI, IDrBody,
                 NonceI, NonceR,
                 IkeSaInitRespBytes, Apn,
                 PeerIP, PeerPort, Data0) ->
    %% The default bearer of this PDN connection gets an EPS bearer ID not
    %% used by the UE's other PDN connections (TS 29.274 §7.2.1).
    case epdg_ue_registry:claim_ebi(IMSI, self(), lists:seq(5, 15)) of
        {ok, Ebi} ->
            create_s2b_session(MsgId, InFlags, ISPI, RSPI, InnerPayloads,
                               IMSI, IDrBody, NonceI, NonceR,
                               IkeSaInitRespBytes, Apn, Ebi,
                               PeerIP, PeerPort, Data0);
        {error, no_free_ebi} ->
            logger:warning("No free EPS bearer ID for IMSI=~p APN=~p: "
                           "too many PDN connections", [IMSI, Apn]),
            send_ike_notify_and_stop(MsgId, InFlags, ISPI, RSPI,
                                     ?N_MAX_CONNECTION_REACHED, Data0)
    end.

create_s2b_session(MsgId, InFlags, ISPI, RSPI,
                   InnerPayloads, IMSI, IDrBody,
                   NonceI, NonceR,
                   IkeSaInitRespBytes, Apn, Ebi,
                   PeerIP, PeerPort,
                   #data{keys_params = KeyParams, ike_keys = Keys,
                         eap_msk = MSK} = Data0) ->
    LocalCTeid = new_teid(),
    LocalUTeid = new_teid(),
    %% PDN type: honour the UE's IKEv2 CFG_REQUEST when dual-stack is enabled,
    %% otherwise force IPv4 (historical behaviour). The PGW still has the final
    %% say via the Create-Session PAA; we set up whatever it actually grants.
    PdnType = requested_pdn_type(Data0),
    %% 3GPP->non-3GPP handover attach (TS 24.302 §6.4): if the UE requested its
    %% existing IMS address in the IKEv2 CFG_REQUEST, relay it to the PGW so the
    %% PDN (and any active call) survive the handover instead of being torn down
    %% and re-created on a fresh address.
    #{v4 := HoV4, v6 := HoV6} = requested_handover_addrs(Data0#data.cp_body),
    logger:info("S2b Create-Session IMSI=~p APN=~p EBI=~B pdn_type=~B "
                "(1=v4 2=v6 3=v4v6) handover_v4=~p handover_v6=~p",
                [IMSI, Apn, Ebi, PdnType, HoV4, HoV6]),
    CsrParams = #{
            imsi         => IMSI,
            apn          => Apn,
            rat_type     => 3,           %% WLAN
            pdn_type     => PdnType,
            handover_v4  => HoV4,
            handover_v6  => HoV6,
            ebi          => Ebi,
            local_c_teid => LocalCTeid,
            local_u_teid => LocalUTeid
        },
    %% The client answers within its own retransmission budget; should the
    %% call still time out, fail this attach rather than crash the FSM.
    CsrResult = try epdg_gtpc_client:create_session_request(CsrParams)
                catch exit:{timeout, _} -> {error, call_timeout}
                end,
    case CsrResult of
        %% TS 29.274 §8.4 Table 8.4-1: cause values 16..63 are the
        %% "Acceptance" range, 64..239 are "Rejection". For a dual-stack
        %% (pdn_type=3) request the PGW commonly answers with cause 18
        %% ("New PDN type due to network preference") or 19 ("...due to
        %% single address bearer only") when it grants a narrower PDN type
        %% than requested (e.g. IPv4-only) -- these are SUCCESS, not failure.
        %% We honour whatever PAA the PGW actually allocated in
        %% finalize_ike_auth (extract_pdn_attrs/1), so any acceptance cause
        %% proceeds. (undefined = cause IE absent, treat as accepted.)
        {ok, #{cause := Cause} = Resp}
          when Cause =:= undefined
               orelse (Cause >= 16 andalso Cause =< 63) ->
            %% Keep the EBI this PDN connection was created with when the
            %% PGW does not echo one: teardown and Delete Bearer handling
            %% read it from the stored response (linked_ebi/1).
            register_bearer_then_finalize(MsgId, InFlags, ISPI, RSPI,
                               InnerPayloads, IMSI, IDrBody,
                               NonceI, NonceR,
                               IkeSaInitRespBytes, MSK,
                               KeyParams, Keys,
                               LocalCTeid, LocalUTeid,
                               with_linked_ebi(Resp, Ebi),
                               PeerIP, PeerPort, Data0);
        {ok, #{cause := Cause}} ->
            logger:warning("S2b Create-Session rejected cause=~B IMSI=~p "
                           "APN=~p", [Cause, IMSI, Apn]),
            send_ike_notify_and_stop(MsgId, InFlags, ISPI, RSPI,
                                     csr_reject_notify(Cause), Data0);
        {error, Reason} ->
            logger:warning("S2b Create-Session failed: ~p IMSI=~p",
                           [Reason, IMSI]),
            send_ike_notify_and_stop(MsgId, InFlags, ISPI, RSPI,
                                     37, Data0)
    end.

%% Register the UE's bearer with the GTP-U forwarder BEFORE any kernel
%% state (Child SAs, XFRM policies) is installed. The forwarder
%% validates the PGW-assigned inner IP against the configured UE pools
%% (EPDG_UE_IP_POOLS): a UE outside every pool would complete the attach
%% but have a dead uplink — its packets could never be attributed to a
%% bearer on the shared TUN — so abort the IKE_AUTH instead of handing
%% out a broken tunnel. The same reasoning applies to ANY other failed
%% registration (an {error, _} we don't know, a forwarder crash): the
%% bearer is not in by_inner_ip, so the tunnel would come up with a
%% dead uplink — abort those too (see classify_register_ue_result/1).
%% Only a forwarder that is not running / not answering (noproc,
%% call timeout) keeps the historical best-effort behaviour, as the
%% documented degraded / dev mode. On rejection nothing needs rolling
%% back except the S2b session, which terminate/3 Delete-Sessions via
%% #data; a registration that landed despite a caller-side timeout is
%% cleaned up by the forwarder's owner_pid monitor when this FSM stops.
register_bearer_then_finalize(MsgId, InFlags, ISPI, RSPI, InnerPayloads,
                              IMSI, IDrBody, NonceI, NonceR,
                              IkeSaInitRespBytes, MSK, KeyParams, Keys,
                              LocalCTeid, LocalUTeid, Resp,
                              PeerIP, PeerPort, Data0) ->
    Pdn = extract_pdn_attrs(Resp),
    UeInnerIp  = maps:get(ip4, Pdn),
    UeInnerIp6 = maps:get(ip6, Pdn),
    {PgwUIp, PgwUTeid} = pgw_u_from_resp(Resp),
    RegResult = (catch epdg_gtpu_forwarder:register_ue(#{
                     pgw_u_teid   => PgwUTeid,
                     pgw_u_ip     => PgwUIp,
                     ue_inner_ip  => UeInnerIp,
                     ue_inner_ip6 => UeInnerIp6,
                     imsi         => IMSI,
                     owner_pid    => self(),
                     local_teid_hint => LocalUTeid})),
    case classify_register_ue_result(RegResult) of
        proceed ->
            finalize_ike_auth(MsgId, InFlags, ISPI, RSPI, InnerPayloads,
                               IDrBody, NonceI, NonceR,
                               IkeSaInitRespBytes, MSK,
                               KeyParams, Keys,
                               LocalCTeid, LocalUTeid, Resp,
                               PeerIP, PeerPort, Data0);
        degraded ->
            logger:warning("GTP-U forwarder unavailable (~p) — proceeding "
                           "without bearer registration (degraded / dev "
                           "mode) IMSI=~p", [RegResult, IMSI]),
            finalize_ike_auth(MsgId, InFlags, ISPI, RSPI, InnerPayloads,
                               IDrBody, NonceI, NonceR,
                               IkeSaInitRespBytes, MSK,
                               KeyParams, Keys,
                               LocalCTeid, LocalUTeid, Resp,
                               PeerIP, PeerPort, Data0);
        Reject ->
            case Reject of
                reject_pool ->
                    logger:error("S2b PAA ~p / ~p outside configured UE "
                                 "pools (EPDG_UE_IP_POOLS) — aborting "
                                 "attach IMSI=~p",
                                 [UeInnerIp, UeInnerIp6, IMSI]);
                reject_other ->
                    logger:error("GTP-U bearer registration failed: ~p — "
                                 "aborting attach rather than handing out "
                                 "a tunnel with a dead uplink IMSI=~p",
                                 [RegResult, IMSI])
            end,
            Data1 = Data0#data{pgw_session =
                        Resp#{ue_inner_ip  => UeInnerIp,
                              ue_inner_ip6 => UeInnerIp6,
                              local_c_teid => LocalCTeid,
                              local_u_teid => LocalUTeid}},
            send_ike_notify_and_stop(MsgId, InFlags, ISPI, RSPI,
                                     36, Data1) %% INTERNAL_ADDRESS_FAILURE
    end.

%% Classify the (caught) result of epdg_gtpu_forwarder:register_ue/1:
%%
%%   proceed      - registration succeeded; continue the attach.
%%   degraded     - forwarder not running / not answering ({'EXIT',
%%                  noproc | timeout}): the documented degraded / dev
%%                  mode — continue best-effort.
%%   reject_pool  - PGW PAA outside every configured pool: abort the
%%                  IKE_AUTH with INTERNAL_ADDRESS_FAILURE (36).
%%   reject_other - any other error or crash: the bearer is NOT in
%%                  by_inner_ip, so the UE would get a working IPsec
%%                  tunnel with a dead uplink. A failed attach with a
%%                  log beats a silent half tunnel — abort with 36.
-spec classify_register_ue_result(term()) ->
        proceed | degraded | reject_pool | reject_other.
classify_register_ue_result({ok, _}) ->
    proceed;
classify_register_ue_result({error, ue_ip_outside_configured_pools}) ->
    reject_pool;
classify_register_ue_result({'EXIT', {noproc, _}}) ->
    degraded;
classify_register_ue_result({'EXIT', {timeout, _}}) ->
    degraded;
classify_register_ue_result(_Other) ->
    reject_other.

%% RFC 5685 §5: optionally redirect the UE at IKE_AUTH time (the "staging
%% weiche" use case) instead of setting up a Child SA. Gated behind the same
%% enable + REDIRECT_SUPPORTED checks as the drain path PLUS a policy
%% predicate (should_redirect_at_auth/1), which is a stub returning false, so
%% this is off by default and finalize_ike_auth_setup/18 below runs exactly
%% as before. Note: finalize runs AFTER the GTP-C Create-Session, so a real
%% deployment must decide the redirect earlier (before S2b setup) to avoid an
%% orphaned PDN — this hook only wires the mechanism.
finalize_ike_auth(MsgId, InFlags, ISPI, RSPI, InnerPayloads,
                   IDrBody, NonceI, NonceR,
                   IkeSaInitRespBytes, MSK, KeyParams, Keys,
                   LocalCTeid, LocalUTeid, GtpcResp,
                   PeerIP, PeerPort, Data0) ->
    case redirect_at_auth_chain(Data0) of
        [] ->
            finalize_ike_auth_setup(MsgId, InFlags, ISPI, RSPI, InnerPayloads,
                                    IDrBody, NonceI, NonceR, IkeSaInitRespBytes,
                                    MSK, KeyParams, Keys, LocalCTeid, LocalUTeid,
                                    GtpcResp, PeerIP, PeerPort, Data0);
        RedirectChain ->
            finalize_ike_auth_redirect(MsgId, InFlags, ISPI, RSPI, IDrBody,
                                       NonceI, IkeSaInitRespBytes, MSK,
                                       KeyParams, Keys, PeerIP, PeerPort,
                                       RedirectChain, Data0)
    end.

%% Build the RFC 5685 REDIRECT notify chain for a setup-time redirect, or []
%% when this session must not be redirected at IKE_AUTH. Reuses drain_action/1
%% for the enable + target + REDIRECT_SUPPORTED gating; should_redirect_at_auth/1
%% is the additional policy predicate.
-spec redirect_at_auth_chain(#data{}) -> [{notify, binary()}].
redirect_at_auth_chain(Data) ->
    case should_redirect_at_auth(Data) andalso drain_action(Data) of
        {redirect, {GwType, GwId}} ->
            %% No nonce: the IKE_AUTH exchange is already protected (RFC 5685
            %% §5 reserves the nonce for the unauthenticated IKE_SA_INIT case).
            RedirectData = epdg_ikev2_codec:encode_redirect_notify_data(
                             GwType, GwId, <<>>),
            [{notify, epdg_ikev2_codec:encode_notify_payload(
                        0, ?N_REDIRECT, <<>>, RedirectData)}];
        _ ->
            []
    end.

%% Policy predicate for a setup-time (IKE_AUTH) redirect. Stub: always false,
%% so IKE_AUTH-time redirect stays off regardless of config. Replace with a
%% real policy (e.g. IMSI/APN match or a dedicated config hook) to enable it.
%% TODO: source this decision from config / subscriber policy.
-spec should_redirect_at_auth(#data{}) -> boolean().
should_redirect_at_auth(_Data) ->
    false.

%% Send an IKE_AUTH response that redirects the UE (IDr + AUTH + N(REDIRECT))
%% and installs NO Child SA. Best-effort, then tears the half-open session
%% down so the UE re-establishes to the redirect target.
finalize_ike_auth_redirect(MsgId, InFlags, ISPI, RSPI, IDrBody, NonceI,
                           IkeSaInitRespBytes, MSK, KeyParams, Keys,
                           PeerIP, PeerPort, RedirectChain, Data0) ->
    #{prf := PRF} = KeyParams,
    AuthSig = epdg_ikev2_crypto:build_responder_psk_auth(
                PRF, MSK, IkeSaInitRespBytes, NonceI,
                maps:get(sk_pr, Keys), IDrBody),
    AuthBin = epdg_ikev2_codec:encode_auth_payload(2, AuthSig),
    InnerChain = [{idr, IDrBody}, {auth, AuthBin}] ++ RedirectChain,
    RespFlags = (InFlags band (bnot 16#08)) bor 16#20,
    Hdr = #{initiator_spi     => ISPI,
            responder_spi     => RSPI,
            exchange_type_raw => 35,
            flags             => RespFlags,
            message_id        => MsgId},
    case encrypt_and_mirror(KeyParams, Keys, Hdr, InnerChain, Data0) of
        {ok, RespBytes} ->
            catch ike_send(PeerIP, PeerPort, RespBytes),
            epdg_metrics:inc(ike_redirects_sent_total),
            logger:info("IKE_AUTH REDIRECT response sent (~B bytes) IMSI=~p",
                        [byte_size(RespBytes), Data0#data.imsi]),
            {stop, {shutdown, redirected}, Data0};
        {error, EErr} ->
            logger:warning("IKE_AUTH REDIRECT encode failed: ~p IMSI=~p",
                           [EErr, Data0#data.imsi]),
            {stop, {shutdown, redirect_encode_failed}, Data0}
    end.

finalize_ike_auth_setup(MsgId, InFlags, ISPI, RSPI, InnerPayloads,
                   IDrBody, NonceI, NonceR,
                   IkeSaInitRespBytes, MSK, KeyParams, Keys,
                   LocalCTeid, LocalUTeid, GtpcResp,
                   PeerIP, PeerPort, Data0) ->
    #{prf := PRF} = KeyParams,

    %% RFC 7296 §2.16: in the EAP flow, SAi2 / TSi / TSr arrive in the
    %% FIRST IKE_AUTH message together with IDi — the post-EAP-Success
    %% AUTH message only carries AUTH. We stashed those payload bodies
    %% into #data{} in handle_ike_auth_request/3; prefer them here, and
    %% only fall back to the current (post-EAP) InnerPayloads for the
    %% corner case where a non-EAP UE sent SAi2 alongside AUTH.
    SaiBin = case Data0#data.sai2_body of
                 undefined ->
                     case epdg_ikev2_codec:find_payload(sa, InnerPayloads) of
                         {ok, #{data := SB}} -> SB;
                         _                   -> undefined
                     end;
                 SB2 -> SB2
             end,
    ChildSuite = case SaiBin of
        undefined -> default_child_suite();
        _ ->
            case epdg_ikev2_codec:decode_child_sa_payload(SaiBin) of
                {ok, S} -> S;
                _       -> default_child_suite()
            end
    end,

    EncKeyLen   = epdg_ikev2_codec:child_enc_key_len(maps:get(encr, ChildSuite)),
    IntegKeyLen = epdg_ikev2_codec:child_integ_key_len(maps:get(integ, ChildSuite, none)),
    Needed      = 2 * (EncKeyLen + IntegKeyLen),

    %% RFC 7296 §2.17: KEYMAT = prf+(SK_d, Ni|Nr). Split into:
    %%   SK_ei_child | SK_ai_child | SK_er_child | SK_ar_child
    #{key_material := KeyMat} =
        epdg_ikev2_crypto:derive_child_keys(PRF, maps:get(sk_d, Keys),
                                             NonceI, NonceR, Needed),
    {SkEiChild, SkAiChild, SkErChild, SkArChild} =
        split_child_keymat(KeyMat, EncKeyLen, IntegKeyLen),

    %% Allocate our (responder) ESP SPI.
    <<ResponderSPIInt:32>> = crypto:strong_rand_bytes(4),
    ResponderSPI = <<ResponderSPIInt:32>>,

    %% Peer SPI (initiator) from the UE's SA payload
    PeerSPI = maps:get(peer_spi, ChildSuite, <<0:32>>),

    %% CP/TS from UE
    Pdn        = extract_pdn_attrs(GtpcResp),
    UeInnerIp  = maps:get(ip4, Pdn),
    UeInnerIp6 = maps:get(ip6, Pdn),
    %% Both families: build_cfg_reply/1 emits the IPv4 AND IPv6 DNS/P-CSCF
    %% attributes regardless of which address was granted, so logging only the
    %% IPv4 lists made an IPv6-only PDN read as if its CFG_REPLY carried no
    %% P-CSCF at all -- the exact failure this field is here to rule out.
    PdnDns     = maps:get(dns4, Pdn),
    PdnDns6    = maps:get(dns6, Pdn),
    PdnPcscf   = maps:get(pcscf4, Pdn),
    PdnPcscf6  = maps:get(pcscf6, Pdn),
    %% Same reasoning as SAi2 above — TSi/TSr were stashed from the
    %% first IKE_AUTH. Fall back to whatever the post-EAP AUTH message
    %% happens to carry only if the stash is empty (defensive).
    {UeTsi, UeTsr} = extract_ts_stashed_or(Data0, InnerPayloads),

    SrcMark = install_child_sas(PeerIP, PeerPort, PeerSPI, ResponderSPI,
                                ChildSuite,
                                SkEiChild, SkAiChild, SkErChild, SkArChild,
                                UeInnerIp, UeInnerIp6),

    %% Bearer registration with the GTP-U forwarder already happened in
    %% register_bearer_then_finalize/19, before any kernel state was
    %% installed; only the PGW-U TEID is still needed here (for #data).
    {_PgwUIp, PgwUTeid} = pgw_u_from_resp(GtpcResp),

    %% Route PGW-initiated dedicated bearer requests (Create/Update/Delete
    %% Bearer) to this FSM: they carry the ePDG's local S2b-C TEID in the
    %% GTPv2 header, which epdg_gtpc_client resolves via this mapping.
    catch epdg_ue_registry:register_cteid(LocalCTeid, self()),

    %% Responder AUTH (MSK-based, method 2 = Shared Key MIC)
    AuthSig = epdg_ikev2_crypto:build_responder_psk_auth(
                PRF, MSK, IkeSaInitRespBytes, NonceI,
                maps:get(sk_pr, Keys), IDrBody),
    AuthBin = epdg_ikev2_codec:encode_auth_payload(2, AuthSig),

    %% CFG_REPLY from the PGW's PAA + PCO (IPv4 always, IPv6 when granted)
    CpReplyBin = build_cfg_reply(Pdn),

    %% SAr2: advertise chosen child suite with our SPI
    ChildRespSuite = ChildSuite#{responder_spi => ResponderSPI},
    SaBin = epdg_ikev2_codec:encode_child_sa_response(ChildRespSuite),
    %% TSi/TSr mirror what the UE proposed.
    TsiBin = encode_ts_or_default(UeTsi),
    TsrBin = encode_ts_or_default(UeTsr),

    %% RFC 4555 §3.1: confirm MOBIKE back to the UE only if it offered it
    %% in the first IKE_AUTH. Without this confirmation the UE will not send
    %% UPDATE_SA_ADDRESSES on an address change.
    MobikeChain = case Data0#data.mobike of
        true  -> [{notify, epdg_ikev2_codec:encode_notify_payload(
                              0, ?N_MOBIKE_SUPPORTED, <<>>, <<>>)}];
        false -> []
    end,

    %% RFC 8784 §3: an empty N(PPK_IDENTITY) tells the UE that this SA
    %% uses the PPK it named.
    PpkChain = case Data0#data.ppk_id of
        undefined -> [];
        _ -> [{notify, epdg_ikev2_codec:encode_notify_payload(
                          0, ?N_PPK_IDENTITY, <<>>, <<>>)}]
    end,

    %% IDrBody is already the RFC 7296 §3.5 ID payload body (IDType |
    %% reserved | IDdata) we encoded in the first IKE_AUTH response;
    %% encode_payloads_chain/1 re-wraps it with the generic 4-byte
    %% payload header on its way out.
    InnerChain = [
        {idr,  IDrBody},
        {auth, AuthBin},
        {cp,   CpReplyBin},
        {sa,   SaBin},
        {tsi,  TsiBin},
        {tsr,  TsrBin}
    ] ++ MobikeChain ++ PpkChain,

    RespFlags = (InFlags band (bnot 16#08)) bor 16#20,
    Hdr = #{initiator_spi     => ISPI,
            responder_spi     => RSPI,
            exchange_type_raw => 35,
            flags             => RespFlags,
            message_id        => MsgId},

    case encrypt_and_mirror(KeyParams, Keys, Hdr, InnerChain, Data0) of
        {ok, RespBytes} ->
            catch ike_send(PeerIP, PeerPort, RespBytes),
            logger:info("IKE_AUTH final response sent (~B bytes) IMSI=~p "
                        "ue_inner_ip=~p ue_inner_ip6=~p "
                        "pcscf4=~p pcscf6=~p dns4=~p dns6=~p",
                        [byte_size(RespBytes), Data0#data.imsi,
                         UeInnerIp, UeInnerIp6,
                         PdnPcscf, PdnPcscf6, PdnDns, PdnDns6]),
            epdg_metrics:inc(ike_auth_success_total),
            Data1 = Data0#data{
                child_sa = #{spi_in  => ResponderSPIInt,
                             spi_out => binary_to_int(PeerSPI),
                             suite   => ChildRespSuite,
                             %% Source-check mark of the inbound SA (KI-58);
                             %% a restore asks for it again, since an
                             %% adopted kernel SA keeps writing it.
                             src_mark => SrcMark,
                             %% Everything needed to re-install this Child SA
                             %% against a new outer address on a MOBIKE move
                             %% (RFC 4555 §3.2) or to delete it precisely on
                             %% teardown.
                             reinstall => #{peer_spi    => PeerSPI,
                                            resp_spi    => ResponderSPI,
                                            suite       => ChildSuite,
                                            sk_ei       => SkEiChild,
                                            sk_ai       => SkAiChild,
                                            sk_er       => SkErChild,
                                            sk_ar       => SkArChild,
                                            ue_inner_ip => UeInnerIp,
                                            ue_inner_ip6 => UeInnerIp6}},
                pgw_session = GtpcResp#{ue_inner_ip => UeInnerIp,
                                          ue_inner_ip6 => UeInnerIp6,
                                          local_c_teid => LocalCTeid,
                                          local_u_teid => LocalUTeid},
                ue_inner_ip = UeInnerIp,
                ue_inner_ip6 = UeInnerIp6,
                gtpu_teid_local = LocalUTeid,
                gtpu_teid_pgw = PgwUTeid,
                ike_auth_last_resp = RespBytes,
                ike_auth_last_msg_id = MsgId
            },
            {next_state, established, Data1};
        {error, EErr} ->
            logger:warning("IKE_AUTH final response encrypt failed: ~p",
                           [EErr]),
            epdg_metrics:inc(ike_auth_failure_total),
            {stop, normal, Data0}
    end.

%% Default transforms fallback if the UE didn't send an SAi2 we can
%% understand — stick to the same IKE suite we already agreed on.
default_child_suite() ->
    #{encr   => #{type => encr, type_raw => 1, id => 12,
                  attrs => #{key_length => 128}},
      integ  => #{type => integ, type_raw => 3, id => 12, attrs => #{}},
      esn    => #{type => esn, type_raw => 5, id => 0, attrs => #{}},
      proposal_number => 1,
      protocol_id => 3,
      peer_spi    => <<0:32>>}.

split_child_keymat(Mat, E, I) ->
    <<SKei:E/binary, Rest1/binary>> = Mat,
    <<SKai:I/binary, Rest2/binary>> = Rest1,
    <<SKer:E/binary, Rest3/binary>> = Rest2,
    <<SKar:I/binary, _/binary>> = Rest3,
    {SKei, SKai, SKer, SKar}.

%% Requested existing UE address(es) from the IKEv2 CFG_REQUEST, for a
%% 3GPP->non-3GPP handover attach (TS 24.302 §6.4). A non-zero
%% INTERNAL_IP4_ADDRESS / INTERNAL_IP6_ADDRESS means the UE wants to keep that
%% IMS address across the handover; we relay it to the PGW as the Create-Session
%% PAA. Returns #{v4 => .. | undefined, v6 => .. | undefined}; both undefined
%% => fresh attach (dynamic allocation).
%%
%% The IPv6 half is what the observed iPhone failure needed: handing an IPv6 IMS
%% PDN over from LTE it asks for its current prefix (INTERNAL_IP6_ADDRESS
%% fd00:230:babe:22::1/64) and offers no IPv4 attribute at all. Reading only the
%% IPv4 attribute left this undefined, so no PAA and no Handover Indication went
%% to the PGW, it allocated a *different* prefix, and the UE found its cellular
%% and WiFi contexts holding two addresses for one APN
%% ("kDataProtocolFamilyIPv6 - conflict" -> kDataContextDeactivateHandoverConflict
%% -> "Error bringing interface online") and deleted the tunnel ~50 ms after it
%% came up.
requested_handover_addrs(CpBody) when is_binary(CpBody) ->
    case epdg_ikev2_codec:decode_cp_payload(CpBody) of
        {ok, {_CfgType, Attrs}} ->
            #{v4 => handover_v4_from_attrs(Attrs),
              v6 => handover_v6_from_attrs(Attrs)};
        _ ->
            #{v4 => undefined, v6 => undefined}
    end;
requested_handover_addrs(_) ->
    #{v4 => undefined, v6 => undefined}.

handover_v4_from_attrs(Attrs) ->
    case lists:keyfind(internal_ip4_address, 1, Attrs) of
        {_, <<A:8, B:8, C:8, D:8>>} when {A, B, C, D} =/= {0, 0, 0, 0} ->
            {A, B, C, D};
        _ ->
            undefined
    end.

%% INTERNAL_IP6_ADDRESS is 16 address octets + 1 prefix-length octet
%% (RFC 7296 §3.15.1). Tolerate a UE that omits the trailing length.
handover_v6_from_attrs(Attrs) ->
    case lists:keyfind(internal_ip6_address, 1, Attrs) of
        {_, <<Addr:16/binary, _PrefixLen:8>>} -> handover_v6_prefix(Addr);
        {_, <<Addr:16/binary>>}               -> handover_v6_prefix(Addr);
        _                                     -> undefined
    end.

handover_v6_prefix(<<0:128>>) ->
    undefined;
handover_v6_prefix(<<A:16,B:16,C:16,D:16,E:16,F:16,G:16,H:16>>) ->
    %% Ask the PGW for the /64, not the UE's full address: the PGW allocates
    %% prefixes, and the interface identifier in what the UE sent is its own
    %% (and may rotate for privacy), so it must not be part of the request.
    ip6_mask({A,B,C,D,E,F,G,H}, ?UE6_PREFIX_LEN).

%% Determine the S2b PDN type to request from the PGW.
%%   1 = IPv4, 2 = IPv6, 3 = IPv4v6 (TS 29.274 §8.34).
%% When dual-stack is disabled we always request IPv4 (historical default).
%% When enabled we honour what the UE asked for in its IKEv2 CFG_REQUEST
%% (RFC 7296 §3.15): INTERNAL_IP4_ADDRESS (1) and/or INTERNAL_IP6_ADDRESS (8).
requested_pdn_type(#data{cp_body = CpBody}) ->
    case epdg_config:get(ipv6_enabled, false) of
        true  -> pdn_type_from_cp(CpBody);
        _     -> 1
    end.

pdn_type_from_cp(CpBody) when is_binary(CpBody) ->
    case epdg_ikev2_codec:decode_cp_payload(CpBody) of
        {ok, {_CfgType, Attrs}} ->
            HasV4 = lists:keymember(internal_ip4_address, 1, Attrs),
            HasV6 = lists:keymember(internal_ip6_address, 1, Attrs),
            case {HasV4, HasV6} of
                {true,  true}  -> 3;
                {false, true}  -> 2;
                _              -> 1
            end;
        _ -> 1
    end;
pdn_type_from_cp(_) -> 1.

%% Pull UE inner IP(s) / DNS / P-CSCF out of the GTP-C Create-Session-Resp
%% map that our codec returns. Returns a map so the IPv4-only and dual-stack
%% paths share one shape:
%%   #{ip4, ip6, dns4, dns6, pcscf4, pcscf6, pco}
%% ip4 is always present (defaults to 0.0.0.0); ip6 is undefined unless the
%% PGW granted an IPv6 (or IPv4v6) PAA.
extract_pdn_attrs(#{paa := Paa} = Resp) when is_map(Paa) ->
    Pco = maps:get(pco, Resp, #{}),
    #{ip4    => maps:get(ipv4, Paa, {0,0,0,0}),
      ip6    => maps:get(ipv6, Paa, undefined),
      dns4   => maps:get(dns_v4, Pco, []),
      dns6   => maps:get(dns_v6, Pco, []),
      pcscf4 => maps:get(pcscf_v4, Pco, []),
      pcscf6 => maps:get(pcscf_v6, Pco, []),
      pco    => Pco};
extract_pdn_attrs(_) ->
    #{ip4 => {0,0,0,0}, ip6 => undefined,
      dns4 => [], dns6 => [], pcscf4 => [], pcscf6 => [], pco => #{}}.

pgw_u_from_resp(#{pgw_u_fteid := #{ip := IP, teid := T}}) -> {IP, T};
pgw_u_from_resp(_) -> {{0,0,0,0}, 0}.

extract_ts_in(InnerPayloads) ->
    Tsi = case epdg_ikev2_codec:find_payload(tsi, InnerPayloads) of
        {ok, #{data := D1}} ->
            case epdg_ikev2_codec:decode_ts_payload(D1) of
                {ok, Ts} -> Ts;
                _ -> []
            end;
        _ -> []
    end,
    Tsr = case epdg_ikev2_codec:find_payload(tsr, InnerPayloads) of
        {ok, #{data := D2}} ->
            case epdg_ikev2_codec:decode_ts_payload(D2) of
                {ok, Ts2} -> Ts2;
                _ -> []
            end;
        _ -> []
    end,
    {Tsi, Tsr}.

%% Cache helper for the first IKE_AUTH payloads we need later in
%% finalize_ike_auth/N (RFC 7296 §2.16 EAP flow carries SAi2/TSi/TSr in
%% the initial IKE_AUTH, not in the post-EAP-Success AUTH message).
stash_payload_body(Kind, Payloads) ->
    case epdg_ikev2_codec:find_payload(Kind, Payloads) of
        {ok, #{data := B}} -> B;
        _                  -> undefined
    end.

decode_ts_body(undefined) -> [];
decode_ts_body(Body) ->
    case epdg_ikev2_codec:decode_ts_payload(Body) of
        {ok, Ts} -> Ts;
        _        -> []
    end.

%% Prefer stashed TSi/TSr from the first IKE_AUTH; fall back to the
%% current inner payloads only if both are missing (e.g. non-EAP UE that
%% sent TS alongside AUTH).
extract_ts_stashed_or(#data{tsi_body = TsiB, tsr_body = TsrB}, _InnerPayloads)
  when TsiB =/= undefined orelse TsrB =/= undefined ->
    {decode_ts_body(TsiB), decode_ts_body(TsrB)};
extract_ts_stashed_or(_Data, InnerPayloads) ->
    extract_ts_in(InnerPayloads).

encode_ts_or_default([]) ->
    %% Fallback: 0.0.0.0 - 255.255.255.255 full traffic selector
    epdg_ikev2_codec:encode_ts_payload([
        #{ts_type => ipv4_addr_range, ip_protocol => 0,
          start_port => 0, end_port => 65535,
          start_addr => {0,0,0,0}, end_addr => {255,255,255,255}}]);
encode_ts_or_default(List) when is_list(List), List /= [] ->
    epdg_ikev2_codec:encode_ts_payload(List).

%% Build a CFG_REPLY with the PDN attributes returned by the PGW.
%%
%% Address attributes follow what the PGW actually granted. DNS and P-CSCF are
%% emitted for BOTH families regardless: they used to be nested inside the
%% per-family address branches, so an IPv6-only PDN (ip4 = 0.0.0.0) silently
%% dropped the IPv4 P-CSCF the PGW had returned and the reply went out carrying
%% nothing but the address. A UE that cannot use one family filters that entry
%% itself (iOS: "EffectivePcscfList: Only one IP family ... - filtering P-CSCF
%% list"), so offering both costs nothing and losing one costs registration.
%%
%% RFC 7296 §3.15.1 (INTERNAL_IP6_ADDRESS = 16-byte addr + 1-byte prefix
%% length); P-CSCF attributes per RFC 7651 and 3GPP TS 24.302 §8.2.
build_cfg_reply(#{ip4 := Ip4, ip6 := Ip6,
                  dns4 := Dns4, dns6 := Dns6,
                  pcscf4 := Pcscf4, pcscf6 := Pcscf6}) ->
    Addr4 = case Ip4 of
        {0,0,0,0} -> [];
        {A,B,C,D} ->
            [{internal_ip4_address, <<A:8,B:8,C:8,D:8>>},
             {internal_ip4_netmask, <<255:8,255:8,255:8,255:8>>}];
        _ -> []
    end,
    Addr6 = case Ip6 of
        undefined -> [];
        _ ->
            [{internal_ip6_address,
              <<(encode_ip6(Ip6))/binary, ?UE6_PREFIX_LEN:8>>}]
    end,
    Dns = [{internal_ip4_dns, encode_ip4(X)} || X <- Dns4]
       ++ [{internal_ip6_dns, encode_ip6(X)} || X <- Dns6],
    Pcscf = lists:flatmap(fun pcscf4_attrs/1, Pcscf4)
         ++ lists:flatmap(fun pcscf6_attrs/1, Pcscf6),
    epdg_ikev2_codec:encode_cp_payload(2, Addr4 ++ Addr6 ++ Dns ++ Pcscf).

%% One IPv4 P-CSCF, twice: the RFC 7651 attribute (20) and the 3GPP private-use
%% one (16389, TS 24.302 §8.1.2.2). Known stacks read 20 today, but the IPv6
%% side (below) already has to carry both numbering schemes, and a UE that only
%% reads the 3GPP number would otherwise silently lose its IPv4 P-CSCF.
pcscf4_attrs(Addr) ->
    Bin = encode_ip4(Addr),
    [{p_cscf_ip4_address, Bin},
     {p_cscf_ip4_address_3gpp, Bin}].

%% One IPv6 P-CSCF, twice: the RFC 7651 attribute (21) and the 3GPP private-use
%% one (16390). iOS requests the latter and ignores the former, other stacks do
%% the reverse, and a UE that understands both just sees the same address listed
%% twice.
pcscf6_attrs(Addr) ->
    Bin = encode_ip6(Addr),
    [{p_cscf_ip6_address, Bin},
     {p_cscf_ip6_address_3gpp, Bin}].

encode_ip4({A,B,C,D}) -> <<A:8,B:8,C:8,D:8>>.

encode_ip6({A,B,C,D,E,F,G,H}) ->
    <<A:16,B:16,C:16,D:16,E:16,F:16,G:16,H:16>>.

%%--------------------------------------------------------------------
%% Install IPsec SAs + policies for the freshly-negotiated Child SA.
%% Error handling is best-effort: if xfrm fails the UE won't be able
%% to send/receive traffic but IKE signalling still stays up so the
%% operator sees the failure via logs/metrics.
%%--------------------------------------------------------------------

install_child_sas(UeOuter, PeerPort, PeerSPI, RespSPI, Suite,
                  SkEiChild, SkAiChild, SkErChild, SkArChild,
                  UeInnerIp, UeInnerIp6) ->
    install_child_sas(UeOuter, PeerPort, PeerSPI, RespSPI, Suite,
                      SkEiChild, SkAiChild, SkErChild, SkArChild,
                      UeInnerIp, UeInnerIp6, binary_to_int(RespSPI)).

%% Reqid: the inbound SPI of the session's FIRST Child SA. A rekeyed
%% Child SA keeps it, so the policies stay untouched (child_reqid/1).
install_child_sas({U_A, U_B, U_C, U_D} = UeOuter, PeerPort, PeerSPI, RespSPI,
                   Suite,
                   SkEiChild, SkAiChild, SkErChild, SkArChild,
                   UeInnerIp, UeInnerIp6, Reqid) ->
    LocalOuter = local_outer_ip(),
    SpiInInt   = binary_to_int(RespSPI),
    SpiOutInt  = binary_to_int(PeerSPI),
    EncAlgIn   = child_enc_alg(maps:get(encr, Suite)),
    IntegAlgIn = child_integ_alg(maps:get(integ, Suite, none)),
    %% ESN (RFC 4304): negotiated per Child SA; both kernel SAs must be
    %% installed with the XFRM ESN flag or sequence numbers desynchronise.
    EsnFlag    = case maps:get(esn, Suite, none) of
        #{id := 1} -> true;
        _          -> false
    end,

    %% Unique reqid per Child SA, applied to BOTH ESP SAs and to all
    %% three XFRM policies installed below. Multiple UEs can share one
    %% public IP (CGNAT, or simply two handsets on one home router — a
    %% normal VoWiFi case, TS 23.402 / RFC 3948), so the UE outer
    %% (src,dst) tuple is NOT unique per tunnel. The responder SPI we
    %% minted for this UE's inbound Child SA is unique, so we reuse it as
    %% the reqid that ties this UE's policy templates to its own SA pair.

    %% Claim the ESP SA pair for this FSM BEFORE any kernel state exists
    %% (claim-first): the XFRM reconciler treats unclaimed kernel SAs as
    %% orphans, and this ordering guarantees it can never observe an
    %% installed-but-unclaimed SA of a live session. Runs in the FSM
    %% process for every install path (IKE_AUTH finalize, MOBIKE move,
    %% session restore).
    catch epdg_ue_registry:register_esp_spis(SpiInInt, SpiOutInt, self()),
    catch epdg_ue_registry:register_esp_spis(Reqid, Reqid, self()),

    %% Idempotency WITHOUT collateral damage: remove only THIS UE's own
    %% prior SA pair (exact SPI + endpoint) before re-installing — e.g. on
    %% an IKE_AUTH retransmit or an unclean re-dial. A co-NAT'd sibling UE
    %% behind the same public IP has different SPIs and is left untouched.
    %% (The previous `flush_sa_endpoint(src,dst)` deleted by outer IP pair
    %% only and so wiped that sibling's SAs, black-holing it until it
    %% happened to re-dial.)
    catch epdg_xfrm:delete_sa(#{spi => SpiInInt,
                                src_ip => UeOuter, dst_ip => LocalOuter}),
    catch epdg_xfrm:delete_sa(#{spi => SpiOutInt,
                                src_ip => LocalOuter, dst_ip => UeOuter}),

    %% Source check (KI-58): the inbound SA marks what it decrypts, and the
    %% UE's addresses are registered under that mark before the SA exists,
    %% so no packet of this UE passes unchecked. undefined when the check
    %% is off.
    SrcMark = epdg_srccheck:claim(self(), UeInnerIp, UeInnerIp6, undefined),

    %% Inbound SA: UE → ePDG (SPI = responder SPI we picked)
    InboundParams0 = #{spi => SpiInInt,
                        src_ip => UeOuter,
                        dst_ip => LocalOuter,
                        sa_dir => in,
                        reqid => Reqid,
                        esn => EsnFlag,
                        enc_alg => EncAlgIn,
                        enc_key => SkEiChild,
                        auth_alg => IntegAlgIn,
                        auth_key => SkAiChild},
    InboundParams = maybe_nat_t(with_src_mark(InboundParams0, SrcMark), UeOuter, PeerPort),
    %% Surface the real return of the xfrm call instead of swallowing it.
    %% A silent failure here (EPERM, shell syntax error, etc.) leaves the
    %% kernel without an IPsec SA while IKE_AUTH still completes, and the
    %% UE data plane breaks with no on-box error trail.
    log_xfrm_result(sa_in, SpiInInt,
                    catch epdg_xfrm:create_sa(InboundParams)),

    %% Outbound SA: ePDG → UE (SPI = UE's initiator SPI)
    OutboundParams0 = #{spi => SpiOutInt,
                         src_ip => LocalOuter,
                         dst_ip => UeOuter,
                         sa_dir => out,
                         reqid => Reqid,
                         esn => EsnFlag,
                         enc_alg => EncAlgIn,
                         enc_key => SkErChild,
                         auth_alg => IntegAlgIn,
                         auth_key => SkArChild},
    OutboundParams = maybe_nat_t(OutboundParams0, UeOuter, PeerPort),
    log_xfrm_result(sa_out, SpiOutInt,
                    catch epdg_xfrm:create_sa(OutboundParams)),

    install_ue_policies(UeOuter, LocalOuter, Reqid, UeInnerIp, UeInnerIp6),

    _ = {U_A, U_B, U_C, U_D},  %% silence unused
    SrcMark.

with_src_mark(Params, Mark) when is_integer(Mark) ->
    Params#{set_mark => Mark, set_mark_mask => 16#FFFFE000};
with_src_mark(Params, undefined) ->
    Params.

%% The three per-UE XFRM policies (in/fwd/out) plus the IPv6 set when the
%% PDN is dual-stack. `create_policy` uses `ip xfrm policy update`
%% (create-or-replace), so this is idempotent — also called stand-alone
%% by the session-restore adopt path to re-assert policies against
%% adopted (surviving) kernel SAs.
install_ue_policies(UeOuter, LocalOuter, Reqid, UeInnerIp, UeInnerIp6) ->
    UeCidr  = ip4_cidr(UeInnerIp, 32),
    AnyCidr = "0.0.0.0/0",

    log_xfrm_result(pol_in, 0,
        catch epdg_xfrm:create_policy(#{src => UeCidr, dst => AnyCidr,
                                          direction => in,
                                          reqid => Reqid,
                                          tmpl_src => UeOuter,
                                          tmpl_dst => LocalOuter})),
    %% `dir fwd` is REQUIRED for the uplink data path: after XFRM
    %% decrypts an inbound ESP frame, the Linux kernel checks an
    %% inbound policy matching the *decrypted* inner packet. If that
    %% inner packet is destined for forwarding (dst is not local to
    %% the pod, which is the common case for ePDG → PGW), the kernel
    %% consults `dir fwd`, NOT `dir in`. Without it, every decrypted
    %% packet is dropped with XfrmInNoPols and never reaches the
    %% routing / TUN layer. See xfrm(8) and net/xfrm/xfrm_policy.c.
    log_xfrm_result(pol_fwd, 0,
        catch epdg_xfrm:create_policy(#{src => UeCidr, dst => AnyCidr,
                                          direction => fwd,
                                          reqid => Reqid,
                                          tmpl_src => UeOuter,
                                          tmpl_dst => LocalOuter})),
    log_xfrm_result(pol_out, 0,
        catch epdg_xfrm:create_policy(#{src => AnyCidr, dst => UeCidr,
                                          direction => out,
                                          reqid => Reqid,
                                          tmpl_src => LocalOuter,
                                          tmpl_dst => UeOuter})),

    %% Dual-stack: when the PGW also granted an IPv6 prefix, add the
    %% matching IPv6 inner selectors. The tunnel endpoints (tmpl src/dst)
    %% stay the IPv4 outer node IPs — Linux XFRM supports inner-IPv6 over
    %% an outer-IPv4 tunnel, and both families ride the same ESP SA pair.
    install_v6_policies(UeInnerIp6, UeOuter, LocalOuter, Reqid),
    ok.

%% Install the in/fwd/out XFRM policies for the UE's IPv6 inner prefix.
%% No-op when the UE has no IPv6 (IPv4-only PAA). Reqid pins the policy
%% templates to this UE's Child SA pair (shared with the IPv4 selectors).
install_v6_policies(undefined, _UeOuter, _LocalOuter, _Reqid) -> ok;
install_v6_policies(UeInnerIp6, UeOuter, LocalOuter, Reqid) ->
    Ue6Cidr  = ue6_selector(UeInnerIp6),
    Any6Cidr = "::/0",
    log_xfrm_result(pol6_in, 0,
        catch epdg_xfrm:create_policy(#{src => Ue6Cidr, dst => Any6Cidr,
                                          direction => in,
                                          reqid => Reqid,
                                          tmpl_src => UeOuter,
                                          tmpl_dst => LocalOuter})),
    log_xfrm_result(pol6_fwd, 0,
        catch epdg_xfrm:create_policy(#{src => Ue6Cidr, dst => Any6Cidr,
                                          direction => fwd,
                                          reqid => Reqid,
                                          tmpl_src => UeOuter,
                                          tmpl_dst => LocalOuter})),
    log_xfrm_result(pol6_out, 0,
        catch epdg_xfrm:create_policy(#{src => Any6Cidr, dst => Ue6Cidr,
                                          direction => out,
                                          reqid => Reqid,
                                          tmpl_src => LocalOuter,
                                          tmpl_dst => UeOuter})),
    ok.

%% Log the return of an xfrm mutation. Keeps IKE signalling up on
%% failure (historical behaviour) but leaves a clear audit trail when
%% the kernel refuses the op (EPERM, shell parse, unknown algo, …).
log_xfrm_result(_Kind, _Spi, ok) -> ok;
log_xfrm_result(Kind, Spi, {error, Reason}) ->
    logger:warning("XFRM ~p spi=~.16B FAILED: ~p", [Kind, Spi, Reason]),
    epdg_metrics:inc(xfrm_sa_errors_total),
    error;
log_xfrm_result(Kind, Spi, Other) ->
    logger:warning("XFRM ~p spi=~.16B unexpected: ~p", [Kind, Spi, Other]),
    epdg_metrics:inc(xfrm_sa_errors_total),
    error.

maybe_nat_t(Params, PeerOuter, PeerPort) ->
    %% NAT-T (RFC 3948) covers the entire UDP/4500 datapath. After the
    %% IKE_SA_INIT NAT_DETECTION exchange flags a NAT, the UE migrates
    %% IKE/ESP off UDP/500 onto UDP/4500 (see refresh_peer_port/2).
    %%
    %% Crucially, a *port-translating* NAT (carrier-grade NAT) rewrites
    %% the UE's source port to a random high port (e.g. 57187), NOT 4500.
    %% Keying NAT-T on `PeerPort == 4500` therefore installed a plain-ESP
    %% SA for exactly the NAT'd UEs that need espinudp; the kernel then
    %% dropped every ESP-in-UDP packet at decrypt with XfrmInStateMismatch
    %% (`(x->encap?:0) != ESPINUDP`), so IKE/EAP/GTP-C succeeded but the
    %% whole user plane silently black-holed. Any peer port other than the
    %% raw IKE port (500) means we are on the NAT-T datapath: enable
    %% espinudp and use the observed (NAT-mapped) port.
    case PeerPort of
        500 -> Params;
        P when is_integer(P), P > 0 ->
            Params#{nat_t => true,
                    peer_outer_ip => PeerOuter,
                    peer_udp_port => P,
                    local_udp_port => 4500};
        _ -> Params
    end.

%% When the UE completes the NAT_DETECTION_*_IP exchange during
%% IKE_SA_INIT and one end is behind a NAT, both peers move subsequent
%% IKE traffic to UDP/4500 (RFC 3948). Our FSM stored peer_port from
%% whatever port the very first packet arrived on (usually 500), so
%% without this refresh `maybe_nat_t/3` later sees 500 and installs a
%% plain-ESP XFRM state with no `encap espinudp`. That breaks decryption
%% of the UE's ESP-in-UDP packets silently (XfrmInNoStates stays 0).
refresh_peer_port(#data{peer_port = P} = Data, P) -> Data;
refresh_peer_port(#data{peer_port = Old} = Data, New)
  when is_integer(New), New > 0 ->
    logger:info("UE FSM peer_port updated ~p -> ~p (NAT-T switch)",
                [Old, New]),
    Data#data{peer_port = New};
refresh_peer_port(Data, _Other) -> Data.

local_outer_ip() ->
    %% Best-effort: parse configured outer IP or fall back to 0.0.0.0.
    case epdg_config:get(ike_bind_addr, "0.0.0.0") of
        Str when is_list(Str) ->
            case inet:parse_address(Str) of
                {ok, IP} -> IP;
                _ -> {0,0,0,0}
            end;
        _ -> {0,0,0,0}
    end.

%% IP to choose for the NAT_DETECTION_DESTINATION_IP hash. We want an
%% address that (a) is the one the UE's IKE arrives on internally, and
%% (b) differs from whatever public/NATed IP the UE originally connected
%% to — that's what forces the UE to conclude the ePDG is behind a NAT
%% and migrate to UDP/4500. Use the configured bind addr if it is a
%% concrete IP, otherwise scan interfaces for the first non-loopback
%% IPv4. Falling back to {0,0,0,0} is still safe: the hash will simply
%% differ from the UE's (UE hashes its destination IP), which is exactly
%% what we want.
local_hash_ip() ->
    case local_outer_ip() of
        {0,0,0,0} -> first_non_loopback_v4();
        IP        -> IP
    end.

first_non_loopback_v4() ->
    case inet:getifaddrs() of
        {ok, IFs} -> scan_ifaddrs(IFs);
        _         -> {0,0,0,0}
    end.

scan_ifaddrs([]) -> {0,0,0,0};
scan_ifaddrs([{"lo", _} | Rest]) -> scan_ifaddrs(Rest);
scan_ifaddrs([{_Name, Opts} | Rest]) ->
    case lists:filtermap(fun({addr, {A,B,C,D}}) when A =/= 127 ->
                                 {true, {A,B,C,D}};
                            (_) -> false
                         end, Opts) of
        [IP | _] -> IP;
        []       -> scan_ifaddrs(Rest)
    end.

ip_bytes({A,B,C,D}) -> <<A:8, B:8, C:8, D:8>>;
ip_bytes({A,B,C,D,E,F,G,H}) ->
    <<A:16, B:16, C:16, D:16, E:16, F:16, G:16, H:16>>;
ip_bytes(_) -> <<0,0,0,0>>.

child_enc_alg(#{id := 20, attrs := #{key_length := 256}}) -> aes_gcm_256;
child_enc_alg(#{id := 20, attrs := #{key_length := 192}}) -> aes_gcm_192;
child_enc_alg(#{id := 20, attrs := #{key_length := 128}}) -> aes_gcm_128;
child_enc_alg(#{id := 12, attrs := #{key_length := 256}}) -> aes_cbc_256;
child_enc_alg(#{id := 12, attrs := #{key_length := 192}}) -> aes_cbc_192;
child_enc_alg(#{id := 12, attrs := #{key_length := 128}}) -> aes_cbc_128;
child_enc_alg(_) -> aes_cbc_128.

child_integ_alg(none)          -> none;
child_integ_alg(#{id := 2})    -> hmac_sha1;
child_integ_alg(#{id := 5})    -> aes_xcbc;
child_integ_alg(#{id := 12})   -> hmac_sha256;
child_integ_alg(#{id := 13})   -> hmac_sha384;
child_integ_alg(#{id := 14})   -> hmac_sha512;
child_integ_alg(_)             -> hmac_sha256.

ip4_cidr({A,B,C,D}, Prefix) ->
    lists:flatten(io_lib:format("~B.~B.~B.~B/~B", [A,B,C,D,Prefix])).

ip6_cidr({_,_,_,_,_,_,_,_} = Ip6, Prefix) ->
    lists:flatten(io_lib:format("~s/~B", [inet:ntoa(Ip6), Prefix])).

%% XFRM selector covering all of a UE's IPv6 inner traffic.
%%
%% The PGW allocates a /64 PDN prefix (TS 23.401 §5.3.1.2.2) and the UE derives
%% its own interface identifier from it — an iPhone handed fd00:230:babe:24::1
%% sources traffic from fd00:230:babe:24:ff75:386e:bef4:74ad. Selecting on the
%% single address the PAA named therefore matches nothing the UE actually sends
%% or receives: the kernel drops the uplink on the inbound policy check and
%% never encapsulates the downlink, so the tunnel comes up and then carries no
%% traffic at all (observed as a SIP REGISTER stuck in "Trying" until the UE's
%% 100 s IMS registration timer tore the tunnel down).
%%
%% The host bits are zeroed rather than left in place: the kernel stores and
%% prints the masked form, and delete_ue6_policies/1 has to hand `ip xfrm' a
%% string that matches what create_policy installed or the delete silently
%% no-ops and the policy leaks to the next session.
ue6_selector({_,_,_,_,_,_,_,_} = Ip6) ->
    ip6_cidr(ip6_mask(Ip6, ?UE6_PREFIX_LEN), ?UE6_PREFIX_LEN).

%% Zero everything below PrefixLen. Derived from the prefix length rather than
%% hardcoding "keep 4 hextets" so the two cannot drift apart.
ip6_mask({_,_,_,_,_,_,_,_} = Ip6, PrefixLen)
  when PrefixLen >= 0, PrefixLen =< 128 ->
    <<N:128>> = encode_ip6(Ip6),
    Mask = ((1 bsl PrefixLen) - 1) bsl (128 - PrefixLen),
    <<A:16,B:16,C:16,D:16,E:16,F:16,G:16,H:16>> = <<(N band Mask):128>>,
    {A,B,C,D,E,F,G,H}.

binary_to_int(<<N:32>>) -> N;
binary_to_int(<<N:64>>) -> N;
binary_to_int(B) when is_binary(B) ->
    Sz = byte_size(B) * 8,
    <<N:Sz>> = B, N;
binary_to_int(N) when is_integer(N) -> N.

new_teid() ->
    <<N:32>> = crypto:strong_rand_bytes(4),
    N band 16#FFFFFFFF.

%% Send an IKE_AUTH response carrying a Notify and tear down cleanly.
send_ike_notify_and_stop(MsgId, InFlags, ISPI, RSPI, NotifyType,
                          #data{keys_params = KeyParams, ike_keys = Keys,
                                peer_ip = PeerIP, peer_port = PeerPort} = Data) ->
    NotifyBin = epdg_ikev2_codec:encode_notify_payload(0, NotifyType, <<>>, <<>>),
    RespFlags = (InFlags band (bnot 16#08)) bor 16#20,
    Hdr = #{initiator_spi     => ISPI,
            responder_spi     => RSPI,
            exchange_type_raw => 35,
            flags             => RespFlags,
            message_id        => MsgId},
    case encrypt_and_mirror(KeyParams, Keys, Hdr, [{notify, NotifyBin}], Data) of
        {ok, RespBytes} ->
            catch ike_send(PeerIP, PeerPort, RespBytes);
        _ -> ok
    end,
    {stop, normal, Data}.

send_eap_to_ue(EapOut, MsgId, InFlags, ISPI, RSPI,
               #data{keys_params = KeyParams, ike_keys = Keys,
                     peer_ip = PeerIP, peer_port = PeerPort} = Data0) ->
    EapBin = epdg_ikev2_codec:encode_eap_payload(EapOut),
    RespFlags = (InFlags band (bnot 16#08)) bor 16#20,
    Hdr = #{initiator_spi     => ISPI,
            responder_spi     => RSPI,
            exchange_type_raw => 35,
            flags             => RespFlags,
            message_id        => MsgId},
    {Ask, Data1} = device_identity_request(Data0),
    InnerChain = [{eap, EapBin} | Ask],
    case encrypt_and_mirror(KeyParams, Keys, Hdr, InnerChain, Data1) of
        {ok, RespBytes} ->
            catch ike_send(PeerIP, PeerPort, RespBytes),
            logger:info("IKE_AUTH(cont) sent EAP relay (~p bytes) "
                        "MsgId=~B peer=~p:~p",
                        [byte_size(RespBytes), MsgId, PeerIP, PeerPort]),
            Data1#data{ike_auth_last_resp = RespBytes,
                      ike_auth_last_msg_id = MsgId};
        {error, EErr} ->
            logger:warning("IKE_AUTH(cont) encrypt of relay-EAP failed: ~p",
                           [EErr]),
            Data1
    end.

send_eap_failure_and_stop(MsgId, InFlags, ISPI, RSPI, Data) ->
    EapFailure = build_eap_failure_for(Data),
    Data1 = send_eap_to_ue(EapFailure, MsgId, InFlags, ISPI, RSPI, Data),
    {stop, normal, Data1}.

build_eap_failure_for(#data{eap_next_id = EapId}) ->
    <<4:8, EapId:8, 4:16>>.

pick_user_name(undefined, IMSI) when is_binary(IMSI) -> IMSI;
pick_user_name(<<>>, IMSI)      when is_binary(IMSI) -> IMSI;
pick_user_name(NAI, _)          when is_binary(NAI)  -> NAI;
pick_user_name(_, _) -> <<>>.

msk_len(B) when is_binary(B) -> byte_size(B);
msk_len(_) -> 0.

format_ip({A,B,C,D}) ->
    iolist_to_binary(io_lib:format("~B.~B.~B.~B",[A,B,C,D]));
format_ip(Other) ->
    iolist_to_binary(io_lib:format("~p",[Other])).

%% Dump just enough of an EAP packet to identify what the UE sent.
%% EAP header (RFC 3748 §4): Code(1) | Id(1) | Length(2) | Type(1) | Data...
%% For EAP-AKA / EAP-AKA' (Type 23/50), next byte is Subtype (RFC 4187 §8.1).
log_eap_packet(<<>>) ->
    logger:warning("IKE_AUTH(cont): no EAP payload in inner chain");
log_eap_packet(<<Code:8, Id:8, Len:16>> = Bin) ->
    logger:info("IKE_AUTH(cont) EAP short packet code=~B id=~B len=~B "
                "bytes=~B", [Code, Id, Len, byte_size(Bin)]);
log_eap_packet(<<Code:8, Id:8, Len:16, Type:8, Rest/binary>>) ->
    CodeName = eap_code_name(Code),
    TypeName = eap_type_name(Type),
    SubInfo = case {Type, Rest} of
        {T, <<ST:8, _:8, _:8, _/binary>>} when T =:= 23; T =:= 50 ->
            io_lib:format("subtype=~B(~s)",
                          [ST, eap_aka_subtype_name(ST)]);
        _ -> "no-subtype"
    end,
    Preview = case byte_size(Rest) of
        N when N > 16 -> binary:part(Rest, 0, 16);
        _ -> Rest
    end,
    logger:info("IKE_AUTH(cont) EAP code=~B(~s) id=~B len=~B type=~B(~s) ~s "
                "rest_bytes=~B preview=~p",
                [Code, CodeName, Id, Len, Type, TypeName, SubInfo,
                 byte_size(Rest), Preview]);
log_eap_packet(Bin) ->
    logger:info("IKE_AUTH(cont) EAP malformed bytes=~B preview=~p",
                [byte_size(Bin), Bin]).

eap_code_name(1) -> "Request";
eap_code_name(2) -> "Response";
eap_code_name(3) -> "Success";
eap_code_name(4) -> "Failure";
eap_code_name(_) -> "?".

eap_type_name(1)  -> "Identity";
eap_type_name(2)  -> "Notification";
eap_type_name(3)  -> "Nak";
eap_type_name(23) -> "AKA";
eap_type_name(50) -> "AKA'";
eap_type_name(_)  -> "?".

eap_aka_subtype_name(1)  -> "AKA-Challenge";
eap_aka_subtype_name(2)  -> "AKA-Authentication-Reject";
eap_aka_subtype_name(4)  -> "AKA-Synchronization-Failure";
eap_aka_subtype_name(5)  -> "AKA-Identity";
eap_aka_subtype_name(11) -> "SIM/AKA-Notification";
eap_aka_subtype_name(12) -> "AKA-Reauthentication";
eap_aka_subtype_name(13) -> "AKA-Client-Error";
eap_aka_subtype_name(_)  -> "?".

%%====================================================================
%% CREATE_CHILD_SA (RFC 7296 §1.3, §2.8, §2.18), responder only
%%
%% The UE rekeys; the ePDG answers and never starts a rekey itself.
%%   - SA with an IKE proposal: rekey of the IKE SA. The new IKE SA takes
%%     over the Child SA and the whole session; the old one stays for the
%%     UE's DELETE and for retransmits of this request (old_ike).
%%   - N(REKEY_SA) and an ESP proposal: rekey of the Child SA, with or
%%     without a new key exchange. The old SA pair stays in the kernel
%%     until the UE deletes it (old_child_sas).
%%   - an ESP proposal without N(REKEY_SA): a second Child SA. One PDN
%%     connection has one Child SA on SWu, so NO_ADDITIONAL_SAS.
%%====================================================================

handle_create_child_sa(#{message_id := MsgId}, _RawData,
                       #data{ccsa_last = {MsgId, Resp},
                             peer_ip = PeerIP, peer_port = PeerPort} = Data) ->
    %% RFC 7296 §2.1: a retransmitted request gets the same response. A
    %% second run would derive other keys than the UE already uses.
    catch ike_send(PeerIP, PeerPort, Resp),
    {keep_state, Data};
handle_create_child_sa(#{message_id := MsgId}, _RawData,
                       #data{ccsa_last = {Last, _}} = Data) when MsgId < Last ->
    %% Older than the last request answered: a replay.
    {keep_state, Data};
handle_create_child_sa(#{message_id := MsgId} = Header, RawData,
                       #data{keys_params = KeyParams, ike_keys = Keys,
                             imsi = IMSI} = Data)
  when is_map(KeyParams), is_map(Keys) ->
    case epdg_ikev2_crypto:decode_encrypted_message(
           KeyParams, Keys, initiator, RawData) of
        {ok, #{payloads := Payloads} = Decoded} ->
            mirror_in(Header, Decoded, Data),
            case create_child_sa_kind(Payloads) of
                rekey_ike ->
                    rekey_ike_sa(MsgId, Payloads, Data);
                {rekey_child, Spi} ->
                    rekey_child_sa(MsgId, Spi, Payloads, Data);
                new_child ->
                    ccsa_reject(MsgId, ?N_NO_ADDITIONAL_SAS, 0, <<>>, <<>>,
                                additional_child_sa, Data);
                invalid ->
                    ccsa_reject(MsgId, ?N_INVALID_SYNTAX, 0, <<>>, <<>>,
                                invalid_syntax, Data)
            end;
        {error, Reason} ->
            %% Not authentic: no response (RFC 7296 §2.21.2).
            logger:warning("CREATE_CHILD_SA: decrypt failed: ~p IMSI=~p",
                           [Reason, IMSI]),
            {keep_state, Data}
    end;
handle_create_child_sa(_Header, _RawData, Data) ->
    {keep_state, Data}.

-spec create_child_sa_kind([map()]) ->
          rekey_ike | {rekey_child, non_neg_integer()} | new_child | invalid.
create_child_sa_kind(Payloads) ->
    case epdg_ikev2_codec:find_payload(sa, Payloads) of
        {ok, #{data := SaBody}} ->
            case epdg_ikev2_codec:decode_sa_payload(SaBody) of
                {ok, [#{protocol_id := 1} | _]} ->
                    rekey_ike;
                {ok, [#{protocol_id := 3} | _]} ->
                    case rekey_sa_spi(Payloads) of
                        undefined -> new_child;
                        Spi       -> {rekey_child, Spi}
                    end;
                _ ->
                    invalid
            end;
        error ->
            invalid
    end.

%% SPI of the ESP SA named by N(REKEY_SA): the SPI the sender of the
%% request expects in its inbound ESP packets (RFC 7296 §3.10), which is
%% this side's outbound SPI.
rekey_sa_spi(Payloads) ->
    case [S || #{type := notify,
                 data := <<3:8, 4:8, ?N_REKEY_SA:16, S:32, _/binary>>}
                   <- Payloads] of
        [Spi | _] -> Spi;
        []        -> undefined
    end.

%% Send a CREATE_CHILD_SA response on the current IKE SA.
ccsa_send(MsgId, Chain, #data{keys_params = KeyParams, ike_keys = Keys,
                              initiator_spi = ISPI, responder_spi = RSPI,
                              peer_ip = PeerIP, peer_port = PeerPort} = Data) ->
    Hdr = #{initiator_spi     => ISPI,
            responder_spi     => RSPI,
            exchange_type_raw => 36,
            flags             => 16#20,
            message_id        => MsgId},
    case encrypt_and_mirror(KeyParams, Keys, Hdr, Chain, Data) of
        {ok, Bytes} = Ok ->
            catch ike_send(PeerIP, PeerPort, Bytes),
            Ok;
        {error, _} = Err ->
            Err
    end.

ccsa_reject(MsgId, NotifyType, Proto, Spi, NotifyData, Reason,
            #data{imsi = IMSI} = Data) ->
    logger:notice("CREATE_CHILD_SA rejected IMSI=~p msg_id=~B: ~p "
                  "(notify ~B)", [IMSI, MsgId, Reason, NotifyType]),
    epdg_metrics:inc(create_child_sa_rejected_total),
    Notify = epdg_ikev2_codec:encode_notify_payload(Proto, NotifyType, Spi,
                                                     NotifyData),
    case ccsa_send(MsgId, [{notify, Notify}], Data) of
        {ok, Resp} -> ue_alive(Data#data{ccsa_last = {MsgId, Resp}});
        {error, _} -> ue_alive(Data)
    end.

ccsa_reject_reason(MsgId, Reason, Data) ->
    ccsa_reject(MsgId, notify_type_for_reason(Reason), 0, <<>>,
                notify_data_for_reason(Reason), Reason, Data).

%% The UE sent an authentic request: it is alive, DPD starts over.
ue_alive(Data) ->
    Interval = epdg_config:get(dpd_interval, ?DPD_INTERVAL),
    {keep_state, Data#data{dpd_failures = 0},
     [{state_timeout, Interval, dpd}]}.

%%--------------------------------------------------------------------
%% Rekey of the IKE SA (RFC 7296 §1.3.2, §2.18)
%%--------------------------------------------------------------------

rekey_ike_sa(MsgId, Payloads, Data) ->
    case rekey_ike_params(Payloads) of
        {ok, #{suite := Suite, peer_dh_pub := PeerPub, nonce_i := NonceI}} ->
            #{dh := #{id := Group}} = Suite,
            {DHPub, DHPriv} = epdg_ikev2_crypto:dh_generate(Group),
            try epdg_ikev2_crypto:dh_compute(Group, PeerPub, DHPriv) of
                Shared ->
                    switch_ike_sa(MsgId, Suite, Group, DHPub, Shared, NonceI,
                                  Data)
            catch _:_ ->
                ccsa_reject_reason(MsgId, invalid_syntax, Data)
            end;
        {error, Reason} ->
            ccsa_reject_reason(MsgId, Reason, Data)
    end.

%% SA (one proposal that names the UE's new 8-octet IKE SPI), Ni and KEi.
-spec rekey_ike_params([map()]) -> {ok, map()} | {error, term()}.
rekey_ike_params(Payloads) ->
    case epdg_ikev2_codec:find_payload(sa, Payloads) of
        {ok, #{data := SaBody}} ->
            case epdg_ikev2_codec:decode_sa_payload(SaBody) of
                {ok, Proposals} ->
                    case epdg_ikev2_codec:select_proposal(Proposals) of
                        {ok, #{spi := <<NewISPI:64>>} = Suite}
                          when NewISPI =/= 0 ->
                            with_ke_and_nonce(Suite, Payloads);
                        {ok, _NoSpi} ->
                            {error, invalid_syntax};
                        {error, _} ->
                            {error, no_proposal_chosen}
                    end;
                {error, _} ->
                    {error, invalid_syntax}
            end;
        error ->
            {error, invalid_syntax}
    end.

switch_ike_sa(MsgId, Suite, Group, DHPub, Shared, NonceI,
              #data{keys_params = #{prf := OldPRF} = OldKeyParams,
                    ike_keys = #{sk_d := OldSKd} = OldKeys,
                    initiator_spi = OldISPI, responder_spi = OldRSPI,
                    imsi = IMSI, apn = Apn, peer_ip = PeerIP,
                    tunnel_id = TunnelId0} = Data0) ->
    #{spi := <<NewISPI:64>>} = Suite,
    case epdg_ikev2_codec:keys_params_for_suite(Suite) of
        {ok, KeyParams0} ->
            NonceR  = epdg_ikev2_crypto:generate_nonce(),
            NewRSPI = epdg_ikev2_crypto:generate_spi(),
            NewKeyParams = KeyParams0#{spi_i => <<NewISPI:64>>,
                                       spi_r => <<NewRSPI:64>>},
            NewKeys = epdg_ikev2_crypto:derive_rekeyed_ike_keys(
                        OldPRF, OldSKd, Shared, NonceI, NonceR, NewKeyParams),
            Chain = [{sa, epdg_ikev2_codec:encode_sa_response(
                            Suite#{spi => <<NewRSPI:64>>})},
                     {nonce, NonceR},
                     {ke, epdg_ikev2_codec:encode_ke_payload(Group, DHPub)}],
            %% The response still belongs to the old IKE SA.
            case ccsa_send(MsgId, Chain, Data0) of
                {ok, Resp} ->
                    %% An IKE SA replaced earlier and never deleted.
                    Data1 = drop_old_ike(Data0),
                    ok = epdg_ue_registry:register(NewRSPI, self(), IMSI, Apn),
                    %% No IKE_SA_INIT retransmit can follow any more.
                    catch epdg_ue_registry:unregister_initiator(PeerIP, OldISPI),
                    Data2 = Data1#data{
                        initiator_spi = NewISPI,
                        responder_spi = NewRSPI,
                        crypto_suite  = Suite,
                        keys_params   = NewKeyParams,
                        ike_keys      = NewKeys,
                        %% Message IDs start again at 0 in both directions
                        %% (RFC 7296 §2.2).
                        message_id    = 0,
                        ccsa_last     = undefined,
                        ike_auth_last_resp   = undefined,
                        ike_auth_last_msg_id = undefined,
                        tunnel_id = case TunnelId0 of
                                        undefined -> OldRSPI;
                                        T -> T
                                    end,
                        old_ike = #{rspi => OldRSPI, ispi => OldISPI,
                                    keys_params => OldKeyParams,
                                    keys => OldKeys,
                                    ccsa_last => {MsgId, Resp}}},
                    %% The store is keyed by the responder SPI.
                    maybe_store_session(Data2),
                    catch epdg_session_store:delete_session(OldRSPI),
                    epdg_metrics:inc(ike_rekey_total),
                    logger:notice("IKE SA rekeyed IMSI=~p RSPI ~.16B -> ~.16B",
                                  [IMSI, OldRSPI, NewRSPI]),
                    Linger = {{timeout, old_ike},
                              ?REKEY_OLD_SA_LINGER, drop},
                    case Data2#data.rr_pending of
                        #{old_ip := OldIP, new_ip := NewIP,
                          new_port := NewPort} ->
                            %% The COOKIE2 request went out on the old IKE
                            %% SA; ask again on the new one.
                            {keep_state, Data3, Actions} =
                                start_rr_check(OldIP, NewIP, NewPort, Data2),
                            {keep_state, Data3, [Linger | Actions]};
                        _ ->
                            {keep_state, Data4, Actions} = ue_alive(Data2),
                            {keep_state, Data4, [Linger | Actions]}
                    end;
                {error, EncErr} ->
                    logger:warning("IKE SA rekey: response not sent: ~p "
                                   "IMSI=~p", [EncErr, IMSI]),
                    {keep_state, Data0}
            end;
        {error, _} ->
            ccsa_reject_reason(MsgId, no_proposal_chosen, Data0)
    end.

%% A request on the IKE SA that a rekey replaced. Only two are expected:
%% a retransmit of the CREATE_CHILD_SA that rekeyed it, and the UE's
%% DELETE of the old IKE SA (RFC 7296 §2.8). Neither touches the session.
handle_old_ike_message(#{exchange_type := create_child_sa,
                         message_id := MsgId, flags := Flags}, _RawData,
                       #data{old_ike = #{ccsa_last := {MsgId, Resp}},
                             peer_ip = PeerIP, peer_port = PeerPort} = Data)
  when (Flags band 16#20) =:= 0 ->
    catch ike_send(PeerIP, PeerPort, Resp),
    {keep_state, Data};
handle_old_ike_message(#{exchange_type := informational,
                         message_id := MsgId, flags := Flags} = Header,
                       RawData,
                       #data{old_ike = #{keys_params := KeyParams,
                                         keys := Keys,
                                         ispi := ISPI, rspi := RSPI},
                             peer_ip = PeerIP, peer_port = PeerPort,
                             imsi = IMSI} = Data)
  when (Flags band 16#20) =:= 0 ->
    case epdg_ikev2_crypto:decode_encrypted_message(
           KeyParams, Keys, initiator, RawData) of
        {ok, #{payloads := Payloads} = Decoded} ->
            mirror_in(Header, Decoded, Data),
            Hdr = #{initiator_spi     => ISPI,
                    responder_spi     => RSPI,
                    exchange_type_raw => 37,
                    flags             => 16#20,
                    message_id        => MsgId},
            case encrypt_and_mirror(KeyParams, Keys, Hdr, [], Data) of
                {ok, Bytes} ->
                    catch ike_send(PeerIP, PeerPort, Bytes);
                _ -> ok
            end,
            case delete_targets(Payloads) of
                ike ->
                    logger:info("Old IKE SA ~.16B deleted by the UE after "
                                "the rekey IMSI=~p", [RSPI, IMSI]),
                    {keep_state, drop_old_ike(Data),
                     [{{timeout, old_ike}, infinity, drop}]};
                _ ->
                    {keep_state, Data}
            end;
        {error, _} ->
            {keep_state, Data}
    end;
handle_old_ike_message(_Header, _RawData, Data) ->
    {keep_state, Data}.

drop_old_ike(#data{old_ike = #{rspi := RSPI}} = Data) ->
    catch epdg_ue_registry:unregister(RSPI),
    Data#data{old_ike = undefined};
drop_old_ike(Data) ->
    Data.

%%--------------------------------------------------------------------
%% Rekey of the Child SA (RFC 7296 §1.3.3, §2.8, §2.17)
%%--------------------------------------------------------------------

rekey_child_sa(MsgId, RekeySpi, Payloads,
               #data{child_sa = #{spi_out := RekeySpi} = OldCS,
                     old_child_sas = Olds,
                     keys_params = #{prf := PRF}, ike_keys = #{sk_d := SKd},
                     peer_ip = PeerIP, peer_port = PeerPort,
                     ue_inner_ip = InnerIp, ue_inner_ip6 = InnerIp6,
                     imsi = IMSI} = Data0) ->
    case rekey_child_params(Payloads) of
        {ok, #{suite := Suite0, nonce_i := NonceI, ke := Ke}} ->
            try child_key_exchange(Ke, Suite0) of
                {KeChain, Shared, Suite} ->
                    NonceR = epdg_ikev2_crypto:generate_nonce(),
                    EncKeyLen = epdg_ikev2_codec:child_enc_key_len(
                                  maps:get(encr, Suite)),
                    IntegKeyLen = epdg_ikev2_codec:child_integ_key_len(
                                    maps:get(integ, Suite, none)),
                    #{key_material := KeyMat} =
                        epdg_ikev2_crypto:derive_child_keys(
                          PRF, SKd, Shared, NonceI, NonceR,
                          2 * (EncKeyLen + IntegKeyLen)),
                    {Ei, Ai, Er, Ar} =
                        split_child_keymat(KeyMat, EncKeyLen, IntegKeyLen),
                    RespSPI = new_esp_spi(),
                    PeerSPI = maps:get(peer_spi, Suite),
                    %% The policies keep pointing at the reqid of the first
                    %% Child SA, so they stay as they are and both SA pairs
                    %% match them while the old one still exists.
                    Reqid = child_reqid(OldCS),
                    %% Inbound first: the UE may send on the new SA as soon
                    %% as it has the response (RFC 7296 §2.8).
                    SrcMark = install_child_sas(
                                PeerIP, PeerPort, PeerSPI, RespSPI, Suite,
                                Ei, Ai, Er, Ar, InnerIp, InnerIp6, Reqid),
                    RespSuite = Suite#{responder_spi => RespSPI},
                    {UeTsi, UeTsr} = extract_ts_in(Payloads),
                    Chain = [{sa, epdg_ikev2_codec:encode_child_sa_response(
                                    RespSuite)},
                             {nonce, NonceR}]
                        ++ KeChain
                        ++ [{tsi, encode_ts_or_default(UeTsi)},
                            {tsr, encode_ts_or_default(UeTsr)}],
                    NewCS = #{spi_in   => binary_to_int(RespSPI),
                              spi_out  => binary_to_int(PeerSPI),
                              suite    => RespSuite,
                              src_mark => SrcMark,
                              reqid    => Reqid,
                              reinstall => #{peer_spi    => PeerSPI,
                                             resp_spi    => RespSPI,
                                             suite       => Suite,
                                             sk_ei       => Ei,
                                             sk_ai       => Ai,
                                             sk_er       => Er,
                                             sk_ar       => Ar,
                                             ue_inner_ip => InnerIp,
                                             ue_inner_ip6 => InnerIp6}},
                    case ccsa_send(MsgId, Chain, Data0) of
                        {ok, Resp} ->
                            Data1 = Data0#data{child_sa = NewCS,
                                               old_child_sas = [OldCS | Olds],
                                               ccsa_last = {MsgId, Resp}},
                            maybe_store_session(Data1),
                            epdg_metrics:inc(child_sa_rekey_total),
                            logger:notice(
                              "Child SA rekeyed IMSI=~p spi_in 0x~8.16.0B -> "
                              "0x~8.16.0B pfs=~p",
                              [IMSI, maps:get(spi_in, OldCS),
                               maps:get(spi_in, NewCS), Ke =/= none]),
                            {keep_state, Data2, Actions} = ue_alive(Data1),
                            {keep_state, Data2,
                             [{{timeout, {old_child, maps:get(spi_in, OldCS)}},
                               ?REKEY_OLD_SA_LINGER, drop}
                              | Actions]};
                        {error, EncErr} ->
                            logger:warning("Child SA rekey: response not "
                                           "sent: ~p IMSI=~p", [EncErr, IMSI]),
                            delete_child_sas(PeerIP, NewCS),
                            catch epdg_ue_registry:unregister_esp_spis(
                                    maps:get(spi_in, NewCS),
                                    maps:get(spi_out, NewCS)),
                            {keep_state, Data0}
                    end
            catch _:_ ->
                ccsa_reject_reason(MsgId, invalid_syntax, Data0)
            end;
        {error, Reason} ->
            ccsa_reject_reason(MsgId, Reason, Data0)
    end;
rekey_child_sa(MsgId, RekeySpi, _Payloads, Data) ->
    %% RFC 7296 §2.25: the SA named by N(REKEY_SA) does not exist (any
    %% more), e.g. it was itself replaced already.
    ccsa_reject(MsgId, ?N_CHILD_SA_NOT_FOUND, 3, <<RekeySpi:32>>, <<>>,
                {child_sa_not_found, RekeySpi}, Data).

%% The new ESP proposal, Ni and, with PFS, the key exchange. `ke' is
%% none or {Group, PeerPublicValue}.
-spec rekey_child_params([map()]) -> {ok, map()} | {error, term()}.
rekey_child_params(Payloads) ->
    {ok, #{data := SaBody}} = epdg_ikev2_codec:find_payload(sa, Payloads),
    case epdg_ikev2_codec:decode_child_sa_payload(SaBody) of
        {ok, #{proposal_number := PN, peer_spi := <<_:32>>} = Suite} ->
            Offered = epdg_ikev2_codec:child_dh_groups(SaBody, PN),
            case {epdg_ikev2_codec:find_payload(nonce, Payloads),
                  child_ke(epdg_ikev2_codec:find_payload(ke, Payloads),
                           Offered)} of
                {{ok, #{data := NonceI}}, {ok, Ke}}
                  when byte_size(NonceI) >= 16, byte_size(NonceI) =< 256 ->
                    {ok, #{suite => Suite, nonce_i => NonceI, ke => Ke}};
                {{ok, _}, {error, _} = Err} ->
                    Err;
                _ ->
                    {error, invalid_syntax}
            end;
        _ ->
            {error, no_proposal_chosen}
    end.

%% Which key exchange the rekey uses. `Offered' are the DH group ids of
%% the chosen proposal (0 = NONE).
-spec child_ke({ok, map()} | error, [non_neg_integer()]) ->
          {ok, none | {non_neg_integer(), binary()}} | {error, term()}.
child_ke(error, Offered) ->
    case Offered =:= [] orelse lists:member(0, Offered) of
        true  -> {ok, none};
        %% The proposal demands a key exchange and none came.
        false -> {error, invalid_syntax}
    end;
child_ke({ok, #{data := KeBody}}, Offered) ->
    Supported = [G || G <- Offered, G =/= 0,
                      epdg_ikev2_codec:is_supported_dh(#{id => G})],
    case epdg_ikev2_codec:decode_ke_payload(KeBody) of
        {ok, {Group, PeerPub}} ->
            case {lists:member(Group, Supported), Supported} of
                {true, _} ->
                    Len = epdg_ikev2_crypto:dh_pub_len(Group),
                    case Len =:= any orelse byte_size(PeerPub) =:= Len of
                        true  -> {ok, {Group, PeerPub}};
                        false -> {error, invalid_syntax}
                    end;
                {false, [First | _]} ->
                    {error, {invalid_ke_payload, First}};
                {false, []} ->
                    {error, no_proposal_chosen}
            end;
        {error, _} ->
            {error, invalid_syntax}
    end.

child_key_exchange(none, Suite) ->
    {[], <<>>, Suite};
child_key_exchange({Group, PeerPub}, Suite) ->
    {Pub, Priv} = epdg_ikev2_crypto:dh_generate(Group),
    Shared = epdg_ikev2_crypto:dh_compute(Group, PeerPub, Priv),
    {[{ke, epdg_ikev2_codec:encode_ke_payload(Group, Pub)}], Shared,
     Suite#{dh => #{type => dh, type_raw => 4, id => Group, attrs => #{}}}}.

new_esp_spi() ->
    case crypto:strong_rand_bytes(4) of
        <<N:32>> when N < 256 -> new_esp_spi();   %% 0-255 are reserved
        Spi -> Spi
    end.

%% The reqid of this session's XFRM policies: the inbound SPI of its
%% first Child SA. It stays claimed in the registry for the whole
%% session, since the XFRM reconciler takes a policy for live as long as
%% its reqid is claimed.
child_reqid(#{reqid := Reqid}) -> Reqid;
child_reqid(#{spi_in := SpiIn}) -> SpiIn.

%% The UE deleted ESP SAs (RFC 7296 §1.4.1): after a rekey, the old pair.
%% `Spis' are the UE's inbound SPIs, this side's outbound ones; the
%% response names this side's inbound SPIs of the same pairs.
handle_child_delete(MsgId, Spis, Echo,
                    #data{child_sa = #{spi_out := Current},
                          old_child_sas = Olds, imsi = IMSI} = Data0) ->
    case lists:member(Current, Spis) of
        true ->
            %% One PDN connection has one Child SA: without it the tunnel
            %% carries nothing, so the session ends as with an IKE DELETE.
            send_informational_response(MsgId, Echo, Data0),
            logger:info("INFORMATIONAL DELETE of the only Child SA from UE "
                        "IMSI=~p - tearing down tunnel", [IMSI]),
            {stop, {shutdown, ue_delete}, Data0};
        false ->
            Gone = [O || #{spi_out := S} = O <- Olds, lists:member(S, Spis)],
            Data1 = lists:foldl(fun release_old_child/2, Data0, Gone),
            SpisIn = [S || #{spi_in := S} <- Gone],
            Chain = case SpisIn of
                        [] -> Echo;
                        _  -> [{delete,
                                epdg_ikev2_codec:encode_delete_esp_payload(
                                  SpisIn)} | Echo]
                    end,
            send_informational_response(MsgId, Chain, Data1),
            {keep_state, Data2, Actions} = ue_alive(Data1),
            {keep_state, Data2,
             [{{timeout, {old_child, S}}, infinity, drop} || S <- SpisIn]
             ++ Actions}
    end;
handle_child_delete(MsgId, _Spis, Echo, Data) ->
    send_informational_response(MsgId, Echo, Data),
    ue_alive(Data).

%% Remove a replaced Child SA pair from the kernel.
release_old_child(#{spi_in := SpiIn, spi_out := SpiOut} = Old,
                  #data{peer_ip = PeerIP, child_sa = Current,
                        old_child_sas = Olds} = Data) ->
    delete_child_sas(PeerIP, Old),
    %% Release-last, as in terminate/3; the reqid stays claimed.
    case is_map(Current) andalso child_reqid(Current) =:= SpiIn of
        true  -> catch epdg_ue_registry:unregister_esp_spis(SpiOut, SpiOut);
        false -> catch epdg_ue_registry:unregister_esp_spis(SpiIn, SpiOut)
    end,
    Data#data{old_child_sas = Olds -- [Old]}.

%% What the Delete payloads of a request delete: the IKE SA, ESP SAs
%% (the sender's inbound SPIs), or nothing.
-spec delete_targets([map()]) -> ike | {esp, [non_neg_integer()]} | none.
delete_targets(Payloads) ->
    Deletes = [epdg_ikev2_codec:decode_delete_payload(D)
               || #{type := delete, data := D} <- Payloads],
    case Deletes of
        [] -> none;
        _ ->
            %% A Delete payload that cannot be read ends the session, as
            %% every Delete payload did before Child SAs could be rekeyed.
            case lists:all(fun({esp, _}) -> true; (_) -> false end, Deletes) of
                true  -> {esp, lists:append([S || {esp, S} <- Deletes])};
                false -> ike
            end
    end.

%%====================================================================
%% INFORMATIONAL handler
%%====================================================================

handle_informational(#{message_id := MsgId} = Header, RawData,
                     #data{keys_params = KeyParams, ike_keys = Keys,
                           imsi = IMSI} = Data0)
  when is_map(KeyParams), is_map(Keys) ->
    %% The UE is the initiator of this exchange, so its peer-direction keys
    %% (SK_ei/SK_ai) decrypt it. We inspect once for DELETE (RFC 7296
    %% §3.11), UPDATE_SA_ADDRESSES (RFC 4555 §3.2) and COOKIE2 (RFC 4555
    %% §4.2.5).
    Payloads = decrypt_informational_payloads(KeyParams, Keys, RawData, Data0),
    %% RFC 4555 §4.2.5: if the UE put a COOKIE2 in its request (to verify
    %% *our* return routability) we MUST echo it verbatim in the response.
    Echo = cookie2_echo_payloads(Payloads),
    case delete_targets(Payloads) of
        {esp, Spis} ->
            handle_child_delete(MsgId, Spis, Echo, Data0);
        ike ->
            %% RFC 7296 §1.4.1: a UE-initiated DELETE is the normal graceful
            %% VoWiFi detach. ACK it, then tear the FSM down so terminate/3
            %% releases the S2b GTP session (TS 29.274 Delete-Session) and
            %% the SWm Diameter session (TS 29.273 STR).
            send_informational_response(MsgId, Echo, Data0),
            logger:info("INFORMATIONAL DELETE received from UE IMSI=~p "
                        "- tearing down tunnel", [IMSI]),
            {stop, {shutdown, ue_delete}, Data0};
        none ->
            case is_mobike_update(Payloads, Data0) of
                true ->
                    %% Use the UDP source IP *and* port the listener observed
                    %% on this request: a CPE NAT rebind / Wi-Fi roam remaps
                    %% both, and the espinudp encapsulation dst port must
                    %% follow the new mapping or the downlink black-holes.
                    NewIP   = maps:get(from_ip,   Header, Data0#data.peer_ip),
                    NewPort = maps:get(from_port, Header, Data0#data.peer_port),
                    handle_mobike_update(MsgId, NewIP, NewPort, Echo, Data0);
                false ->
                    %% RFC 7296 §1.4/§2.4: plain DPD/keepalive INFORMATIONAL
                    %% gets an (empty) response; reset the DPD timer.
                    send_informational_response(MsgId, Echo, Data0),
                    Interval = epdg_config:get(dpd_interval, ?DPD_INTERVAL),
                    {keep_state, Data0#data{dpd_failures = 0},
                     [{state_timeout, Interval, dpd}]}
            end
    end;
handle_informational(_Header, _RawData, Data) ->
    {keep_state, Data}.

%% RFC 4555 §3.5/§3.7. Re-point the IKE SA peer endpoint to the new outer
%% address immediately (so our response and the COOKIE2 probe reach the UE)
%% and ACK the UPDATE_SA_ADDRESSES. The kernel data-plane move is deferred
%% behind a return-routability check unless that check is disabled.
handle_mobike_update(MsgId, NewIP, NewPort, Echo,
                     #data{imsi = IMSI, peer_ip = OldIP} = Data0) ->
    Data1 = Data0#data{peer_ip = NewIP, peer_port = NewPort},
    send_informational_response(MsgId, Echo, Data1),
    case epdg_config:get(mobike_rr_check, true) of
        true ->
            start_rr_check(OldIP, NewIP, NewPort, Data1);
        _ ->
            logger:notice("MOBIKE UPDATE_SA_ADDRESSES IMSI=~p ~s -> ~s:~B "
                          "(RR check disabled)",
                          [IMSI, format_ip(OldIP), format_ip(NewIP), NewPort]),
            Data2 = do_mobike_dataplane_move(OldIP, NewIP, NewPort, Data1),
            Interval = epdg_config:get(dpd_interval, ?DPD_INTERVAL),
            {keep_state, Data2#data{dpd_failures = 0},
             [{state_timeout, Interval, dpd}]}
    end.

%% RFC 4555 §3.7: send a random, unpredictable COOKIE2 (8-64 octets) in a
%% gateway-initiated INFORMATIONAL request to the UE's new address. The
%% data-plane move waits in rr_pending until the UE echoes it back.
start_rr_check(OldIP, NewIP, NewPort,
               #data{imsi = IMSI, message_id = MsgId,
                     responder_spi = RSPI} = Data0) ->
    Cookie = crypto:strong_rand_bytes(16),
    logger:notice("MOBIKE UPDATE_SA_ADDRESSES IMSI=~p ~s -> ~s:~B; starting "
                  "RFC 4555 return-routability check (msg_id=~B)",
                  [IMSI, format_ip(OldIP), format_ip(NewIP), NewPort, MsgId]),
    ok = send_cookie2_request(Cookie, MsgId, Data0),
    %% Persist the consumed message-id after the send (same rationale as
    %% in send_dpd_probe/1).
    catch epdg_session_store:update_message_id(RSPI, MsgId + 1),
    epdg_metrics:inc(mobike_rr_check_total),
    RR = #{old_ip => OldIP, new_ip => NewIP, new_port => NewPort,
           cookie => Cookie, msg_id => MsgId,
           retries => epdg_config:get(mobike_rr_retries, ?MOBIKE_RR_RETRIES)},
    Timeout = epdg_config:get(mobike_rr_timeout, ?MOBIKE_RR_TIMEOUT),
    {keep_state, Data0#data{message_id = MsgId + 1, rr_pending = RR,
                            dpd_failures = 0},
     [{{timeout, rr_check}, Timeout, rr_timeout}]}.

%% Process the UE's reply to our COOKIE2 probe (RFC 4555 §3.7). The UE is
%% the IKE initiator, so it encrypts with its initiator-half keys — exactly
%% what decrypt_informational_payloads/4 already uses.
handle_rr_response(RawData,
                   #data{keys_params = KeyParams, ike_keys = Keys, imsi = IMSI,
                         rr_pending = #{cookie := Cookie, old_ip := OldIP,
                                        new_ip := NewIP, new_port := NewPort}}
                       = Data0) ->
    Payloads = decrypt_informational_payloads(KeyParams, Keys, RawData, Data0),
    case cookie2_value(Payloads) of
        {ok, Cookie} ->
            logger:notice("MOBIKE RR check passed IMSI=~p; committing move "
                          "to ~s:~B", [IMSI, format_ip(NewIP), NewPort]),
            Data1 = do_mobike_dataplane_move(
                      OldIP, NewIP, NewPort,
                      Data0#data{rr_pending = undefined}),
            Interval = epdg_config:get(dpd_interval, ?DPD_INTERVAL),
            {keep_state, Data1#data{dpd_failures = 0},
             [{state_timeout, Interval, dpd},
              {{timeout, rr_check}, infinity, rr_timeout}]};
        {ok, _Other} ->
            %% RFC 4555 §3.7: a mismatching echo means the IKE SA MUST be
            %% closed.
            logger:warning("MOBIKE RR check FAILED IMSI=~p: COOKIE2 mismatch "
                           "- closing IKE SA", [IMSI]),
            epdg_metrics:inc(mobike_rr_fail_total),
            {stop, {shutdown, mobike_rr_mismatch}, Data0};
        error ->
            %% The UE answered (so it is alive) but did not echo COOKIE2.
            %% Conservative: keep the existing path, abandon the move.
            logger:warning("MOBIKE RR check inconclusive IMSI=~p: no COOKIE2 "
                           "in reply - keeping current path", [IMSI]),
            epdg_metrics:inc(mobike_rr_fail_total),
            Interval = epdg_config:get(dpd_interval, ?DPD_INTERVAL),
            {keep_state, Data0#data{rr_pending = undefined, dpd_failures = 0},
             [{state_timeout, Interval, dpd},
              {{timeout, rr_check}, infinity, rr_timeout}]}
    end.

%% RFC 4555 §3.7 RR probe timed out: retransmit a few times (the COOKIE2
%% request travels over UDP), then give up conservatively by keeping the
%% existing path rather than moving to an unverified address.
handle_rr_timeout(#{retries := N, cookie := Cookie, msg_id := MsgId,
                    new_ip := NewIP, new_port := NewPort} = RR,
                  #data{imsi = IMSI} = Data) when N > 0 ->
    logger:info("MOBIKE RR check retransmit IMSI=~p (~B left) to ~s:~B",
                [IMSI, N, format_ip(NewIP), NewPort]),
    ok = send_cookie2_request(Cookie, MsgId, Data),
    Timeout = epdg_config:get(mobike_rr_timeout, ?MOBIKE_RR_TIMEOUT),
    {keep_state, Data#data{rr_pending = RR#{retries := N - 1}},
     [{{timeout, rr_check}, Timeout, rr_timeout}]};
handle_rr_timeout(_RR, #data{imsi = IMSI} = Data) ->
    logger:warning("MOBIKE RR check timed out IMSI=~p - keeping current path",
                   [IMSI]),
    epdg_metrics:inc(mobike_rr_fail_total),
    Interval = epdg_config:get(dpd_interval, ?DPD_INTERVAL),
    {keep_state, Data#data{rr_pending = undefined},
     [{state_timeout, Interval, dpd}]}.

%% Decrypt an INFORMATIONAL request to its inner payload list (or [] on
%% failure). The UE initiated the exchange, so use the initiator keys.
%% Mirrors the decrypted message on the way through: DPD, DELETE, MOBIKE
%% and COOKIE2 all arrive here, and they are the exchanges that are least
%% diagnosable from an encrypted capture.
decrypt_informational_payloads(KeyParams, Keys, RawData, Data) ->
    case epdg_ikev2_crypto:decode_encrypted_message(
           KeyParams, Keys, initiator, RawData) of
        {ok, #{payloads := Payloads, header := Header} = Decoded} ->
            mirror_in(Header, Decoded, Data),
            Payloads;
        _ -> []
    end.

%% Only honour UPDATE_SA_ADDRESSES if we actually negotiated MOBIKE with
%% this UE (RFC 4555 §3.1). The INFORMATIONAL is integrity-protected by the
%% IKE SA, so the peer is authenticated; the data-plane move is additionally
%% gated by a COOKIE2 return-routability check (RFC 4555 §3.7) before the
%% kernel SAs are re-pointed — see handle_mobike_update/5.
is_mobike_update(Payloads, #data{mobike = true}) ->
    find_notify(?N_UPDATE_SA_ADDRESSES, Payloads);
is_mobike_update(_Payloads, _Data) ->
    false.

%% Extract the COOKIE2 notification value (RFC 4555 §4.2.5) from a decrypted
%% payload list. Protocol ID and SPI Size are zero for COOKIE2, so the
%% notification data is the whole cookie.
cookie2_value(Payloads) ->
    case lists:search(
           fun(#{type := notify,
                 data := <<_Proto:8, _SPISize:8, ?N_COOKIE2:16, _/binary>>}) ->
                   true;
              (_) -> false
           end, Payloads) of
        {value, #{data := <<_Proto:8, SPISize:8, ?N_COOKIE2:16, Rest/binary>>}} ->
            <<_SPI:SPISize/binary, Cookie/binary>> = Rest,
            {ok, Cookie};
        _ ->
            error
    end.

%% Re-encode a UE-supplied COOKIE2 as a response payload list to echo it
%% back verbatim (RFC 4555 §4.2.5 MUST), or [] when none was present.
cookie2_echo_payloads(Payloads) ->
    case cookie2_value(Payloads) of
        {ok, Cookie} ->
            [{notify, epdg_ikev2_codec:encode_notify_payload(
                        0, ?N_COOKIE2, <<>>, Cookie)}];
        error ->
            []
    end.

%% RFC 4555 §3.7: a gateway-initiated INFORMATIONAL request carrying a
%% single COOKIE2 notification. We are the IKE SA responder initiating this
%% exchange, so the Initiator flag is clear (RFC 7296 §2.2). Side-effecting
%% send only; the caller manages the message-id counter so retransmits can
%% reuse the same id.
send_cookie2_request(Cookie, MsgId,
                     #data{ike_keys = Keys, keys_params = KeyParams,
                           initiator_spi = ISPI, responder_spi = RSPI,
                           peer_ip = PeerIP, peer_port = PeerPort} = Data)
  when is_map(Keys), is_map(KeyParams),
       is_integer(ISPI), is_integer(RSPI),
       is_tuple(PeerIP), is_integer(PeerPort) ->
    Notify = epdg_ikev2_codec:encode_notify_payload(0, ?N_COOKIE2, <<>>, Cookie),
    Hdr = #{initiator_spi     => ISPI,
            responder_spi     => RSPI,
            exchange_type_raw => 37,
            flags             => 16#00,
            message_id        => MsgId},
    try
        case encrypt_and_mirror(KeyParams, Keys, Hdr, [{notify, Notify}], Data) of
            {ok, Bytes} ->
                catch ike_send(PeerIP, PeerPort, Bytes),
                ok;
            {error, EncErr} ->
                logger:info("MOBIKE RR: COOKIE2 encode failed: ~p", [EncErr]),
                ok
        end
    catch
        Class:Reason:_ ->
            logger:info("MOBIKE RR: COOKIE2 send failed: ~p:~p",
                        [Class, Reason]),
            ok
    end;
send_cookie2_request(_Cookie, _MsgId, _Data) ->
    ok.

%% INFORMATIONAL response carrying ExtraPayloads (e.g. an echoed COOKIE2,
%% RFC 4555 §4.2.5) to the (possibly just-updated) peer. ExtraPayloads is
%% [] for a plain DPD/keepalive or MOBIKE acknowledgement.
send_informational_response(MsgId, ExtraPayloads,
                            #data{keys_params = KeyParams, ike_keys = Keys,
                                  initiator_spi = ISPI, responder_spi = RSPI,
                                  peer_ip = PeerIP,
                                  peer_port = PeerPort} = Data) ->
    Hdr = #{initiator_spi     => ISPI,
            responder_spi     => RSPI,
            exchange_type_raw => 37,
            flags             => 16#20,  %% Response=1, Initiator=0
            message_id        => MsgId},
    case encrypt_and_mirror(KeyParams, Keys, Hdr, ExtraPayloads, Data) of
        {ok, Bytes} -> catch ike_send(PeerIP, PeerPort, Bytes);
        _ -> ok
    end,
    ok.

%%====================================================================
%% Session / Child-SA lifecycle helpers (dedup, cleanup, MOBIKE)
%%====================================================================

%% Assemble the first IKE_AUTH response inner payload chain. With EAP-only
%% authentication (RFC 5998) the certificate and cert-based AUTH are omitted
%% (CertAuth = none); otherwise CertAuth = {CertPayloads, AuthPayload} and
%% they are inserted between IDr and the EAP request, one CERT payload per
%% certificate, the ePDG's own first (RFC 7296 §3.6).
-spec build_first_auth_chain(binary(), binary(),
                             none | {[binary(), ...], binary()}) ->
          [{atom(), binary()}].
build_first_auth_chain(IDrPayload, EapBin, none) ->
    [{idr, IDrPayload}, {eap, EapBin}];
build_first_auth_chain(IDrPayload, EapBin, {CertBins, AuthBin}) ->
    [{idr, IDrPayload}] ++ [{cert, C} || C <- CertBins]
        ++ [{auth, AuthBin}, {eap, EapBin}].

%% Honour RFC 5998 EAP-only only when the operator flag is on *and* the
%% UE offered N(EAP_ONLY_AUTHENTICATION). Exported for the gate tests.
eap_only_selected(Flag, InnerPayloads) ->
    Flag andalso find_notify(?N_EAP_ONLY_AUTHENTICATION, InnerPayloads).

%% Distinguishes "cert because the UE did not offer EAP-only" from
%% "cert because the flag is off" so Samsung failures with the flag
%% disabled are greppable.
eap_only_auth_label(true, _InnerPayloads) ->
    "eap-only";
eap_only_auth_label(false, InnerPayloads) ->
    case find_notify(?N_EAP_ONLY_AUTHENTICATION, InnerPayloads) of
        true  -> "cert (eap-only offered, disabled by config)";
        false -> "cert"
    end.

%% TS 24.302 clause 7.4.1.1: the ePDG asks for the device identity with an
%% N(DEVICE_IDENTITY) that has no value, in the IKE_AUTH response that
%% carries the first EAP request; once per IKE SA. Off unless
%% EPDG_DEVICE_IDENTITY_REQUEST is set. A UE that does not know the
%% notification ignores it (a status type, RFC 7296 §3.10.1).
device_identity_request(#data{device_identity_asked = false, imei = undefined} = Data) ->
    case epdg_config:get(device_identity_request, false) of
        true ->
            Notify = epdg_ikev2_codec:encode_notify_payload(
                       0, ?N_DEVICE_IDENTITY, <<>>,
                       epdg_ikev2_codec:encode_device_identity_request(imei)),
            {[{notify, Notify}], Data#data{device_identity_asked = true}};
        _ ->
            {[], Data}
    end;
device_identity_request(Data) ->
    {[], Data}.

%% The IMEI or IMEISV of an N(DEVICE_IDENTITY) the UE sent, asked or not.
note_device_identity(Payloads, Data) ->
    case [epdg_ikev2_codec:decode_device_identity(Body)
          || #{type := notify,
               data := <<_Proto:8, SPISize:8, ?N_DEVICE_IDENTITY:16,
                         _SPI:SPISize/binary, Body/binary>>} <- Payloads] of
        [{_Type, Digits} | _] -> Data#data{imei = Digits};
        _ -> Data
    end.

%% Scan ALL notify payloads for a given message type (RFC 7296 §3.10).
%% find_payload/2 returns only the first notify regardless of type, so we
%% filter explicitly here. The notify body is
%% <<ProtocolId:8, SPISize:8, NotifyType:16, SPI/binary, Data/binary>>.
find_notify(NotifyType, Payloads) ->
    lists:any(
      fun(#{type := notify,
            data := <<_Proto:8, _SPISize:8, NType:16, _/binary>>}) ->
              NType =:= NotifyType;
         (_) -> false
      end, Payloads).

%% Hash algorithm ids (16 bit each) of the UE's
%% N(SIGNATURE_HASH_ALGORITHMS); [] when it sent none (RFC 7427 §4).
signature_hash_algorithms(Payloads) ->
    case [Ids || #{type := notify,
                   data := <<_Proto:8, SPISize:8, ?N_SIGNATURE_HASH_ALGORITHMS:16,
                             _SPI:SPISize/binary, Ids/binary>>} <- Payloads] of
        [Ids | _] -> [Id || <<Id:16>> <= Ids];
        []        -> []
    end.

%% Tear down any prior live session for this IMSI and APN before the new
%% one registers (see established/3 enter). The old FSM's terminate/3 releases
%% its Child SAs, policies, S2b PDN connection and SWm session. At this
%% point the old session still holds its own (different) UE inner IP — the
%% PGW has not yet freed it — so deleting the old session's inner-IP
%% policies cannot disturb the new session's policies.
supersede_existing_session(undefined, _Apn, _RSPI) -> ok;
supersede_existing_session(IMSI, Apn, RSPI) ->
    case epdg_ue_registry:lookup_by_imsi_apn(IMSI, Apn) of
        {ok, OldPid} when OldPid =/= self() ->
            logger:notice("Superseding stale session for IMSI=~p APN=~p "
                          "(new RSPI=~.16B, old pid=~p)",
                          [IMSI, Apn, RSPI, OldPid]),
            epdg_metrics:inc(session_superseded_total),
            gen_statem:cast(OldPid, supersede);
        _ ->
            ok
    end.

%% Delete this session's inbound + outbound ESP SAs by the full
%% (src,dst,proto,spi) tuple. OuterIP is the UE's current outer address
%% (it changes on a MOBIKE move). The SPI-only delete path does not match
%% espinudp SAs reliably, which is what let stale SAs pile up.
delete_child_sas(OuterIP, #{spi_in := SPIIn, spi_out := SPIOut}) ->
    LocalOuter = local_outer_ip(),
    catch epdg_xfrm:delete_sa(#{spi => SPIIn,
                                src_ip => OuterIP, dst_ip => LocalOuter}),
    catch epdg_xfrm:delete_sa(#{spi => SPIOut,
                                src_ip => LocalOuter, dst_ip => OuterIP}),
    ok;
delete_child_sas(_OuterIP, _) ->
    ok.

%% Delete the three per-UE XFRM policies (in/fwd/out) keyed by the UE inner
%% IP. Mirrors the create_policy calls in install_child_sas/10.
delete_ue_policies(UeInnerIp, UeInnerIp6) ->
    delete_ue_policies(UeInnerIp, UeInnerIp6, #{}).

%% Opts is passed on to epdg_xfrm:delete_policy/1; #{other_mode => true}
%% addresses the policies of the XFRM interface mode we are NOT running in
%% (see restore_child_sas/2).
delete_ue_policies(undefined, UeInnerIp6, Opts) ->
    delete_ue6_policies(UeInnerIp6, Opts);
delete_ue_policies(UeInnerIp, UeInnerIp6, Opts) ->
    UeCidr  = ip4_cidr(UeInnerIp, 32),
    AnyCidr = "0.0.0.0/0",
    catch epdg_xfrm:delete_policy(Opts#{src => UeCidr,  dst => AnyCidr,
                                        direction => in}),
    catch epdg_xfrm:delete_policy(Opts#{src => UeCidr,  dst => AnyCidr,
                                        direction => fwd}),
    catch epdg_xfrm:delete_policy(Opts#{src => AnyCidr, dst => UeCidr,
                                        direction => out}),
    delete_ue6_policies(UeInnerIp6, Opts),
    ok.

delete_ue6_policies(undefined, _Opts) -> ok;
delete_ue6_policies(UeInnerIp6, Opts) ->
    %% Must derive the selector exactly as install_v6_policies/4 did.
    Ue6Cidr  = ue6_selector(UeInnerIp6),
    Any6Cidr = "::/0",
    catch epdg_xfrm:delete_policy(Opts#{src => Ue6Cidr,  dst => Any6Cidr,
                                        direction => in}),
    catch epdg_xfrm:delete_policy(Opts#{src => Ue6Cidr,  dst => Any6Cidr,
                                        direction => fwd}),
    catch epdg_xfrm:delete_policy(Opts#{src => Any6Cidr, dst => Ue6Cidr,
                                        direction => out}),
    ok.

%% RFC 4555 §3.5: move the kernel data plane to the UE's new outer address.
%% Delete the SAs/policies bound to the old address, then re-install them
%% against the new one with the SAME Child SA keys/SPIs. The IKE peer
%% address (peer_ip/peer_port) has already been re-pointed by the caller;
%% only the kernel SAs/policies are moved here, once return routability has
%% been confirmed (RFC 4555 §3.7). Best-effort: any xfrm error is logged by
%% install_child_sas/10, and if the move does not take the UE will redial
%% via DPD as before.
do_mobike_dataplane_move(OldIP, NewIP, NewPort,
                         #data{child_sa = CS, imsi = IMSI} = Data) ->
    case maps:get(reinstall, CS, undefined) of
        #{peer_spi := PeerSPI, resp_spi := RespSPI, suite := Suite,
          sk_ei := Ei, sk_ai := Ai, sk_er := Er, sk_ar := Ar,
          ue_inner_ip := InnerIp} = RI ->
            InnerIp6 = maps:get(ue_inner_ip6, RI, undefined),
            logger:notice("MOBIKE data-plane move IMSI=~p ~s -> ~s:~B",
                          [IMSI, format_ip(OldIP), format_ip(NewIP), NewPort]),
            delete_child_sas(OldIP, CS),
            delete_ue_policies(InnerIp, InnerIp6),
            install_child_sas(NewIP, NewPort, PeerSPI, RespSPI, Suite,
                              Ei, Ai, Er, Ar, InnerIp, InnerIp6,
                              child_reqid(CS)),
            epdg_metrics:inc(mobike_update_total),
            epdg_li_feed:tunnel(moved, session_info(established, Data)),
            %% The UE's outer address/port changed — re-persist so a
            %% restore rebuilds the SAs against the CURRENT endpoint.
            maybe_store_session(Data),
            Data;
        _ ->
            logger:warning("MOBIKE move but no stored Child SA params; "
                           "ignoring IMSI=~p", [IMSI]),
            Data
    end.

%%====================================================================
%% DPD probe (RFC 7296 §2.4)
%%
%% An empty INFORMATIONAL request: the responder (us) initiates an
%% exchange with Flags=Initiator (we start this exchange), exchange_type
%% 37, no inner payloads. The UE must reply with an empty
%% INFORMATIONAL response.
%%====================================================================

send_dpd_probe(#data{ike_keys = Keys, keys_params = KeyParams,
                     initiator_spi = ISPI, responder_spi = RSPI,
                     peer_ip = PeerIP, peer_port = PeerPort,
                     message_id = MsgId} = Data)
  when is_map(Keys), is_map(KeyParams),
       is_integer(ISPI), is_integer(RSPI),
       is_tuple(PeerIP), is_integer(PeerPort) ->
    Hdr = #{initiator_spi     => ISPI,
            responder_spi     => RSPI,
            exchange_type_raw => 37,
            flags             => 16#00,
            message_id        => MsgId},
    try
        case encrypt_and_mirror(KeyParams, Keys, Hdr, [], Data) of
            {ok, Bytes} ->
                catch ike_send(PeerIP, PeerPort, Bytes),
                epdg_metrics:inc(dpd_probes_sent_total),
                %% Persist the consumed message-id AFTER the send (see
                %% epdg_session_store:update_message_id/2 for why after,
                %% not write-ahead).
                catch epdg_session_store:update_message_id(RSPI, MsgId + 1),
                Data#data{message_id = MsgId + 1};
            {error, EncErr} ->
                logger:info("DPD: encode failed: ~p", [EncErr]),
                Data
        end
    catch
        Class:Reason:_ ->
            logger:info("DPD: send failed: ~p:~p", [Class, Reason]),
            Data
    end;
send_dpd_probe(Data) ->
    Data.

%%====================================================================
%% Graceful drain helpers
%%
%% On a rolling upgrade the preStop hook POSTs /admin/drain; that handler
%% flips the readiness flag (so the LoadBalancer de-registers this pod)
%% and casts {drain, Reason} to every live UE FSM via
%% epdg_ue_registry:broadcast/1. Each FSM picks a random jitter in
%% [0, ?DRAIN_MAX_JITTER_MS) so N UEs don't all reconnect to a sibling
%% pod at the same millisecond, then terminates when the jitter fires.
%%====================================================================

%% Pure decision: should this draining session send an RFC 5685 REDIRECT
%% before it is torn down? Returns {redirect, {GwIdentType, GwIdentity}}
%% only when redirect is enabled, a target is configured AND parseable, and
%% the UE advertised N(REDIRECT_SUPPORTED) in its IKE_SA_INIT; otherwise
%% delete_only (the historical behaviour). Depends solely on #data + config
%% so it is unit-testable without a live SA.
-spec drain_action(#data{}) -> {redirect, {1..3, binary()}} | delete_only.
drain_action(#data{redirect_supported = true}) ->
    case {epdg_config:get(redirect_enable, false),
          epdg_config:get(redirect_target, "")} of
        {true, Target} when Target =/= "" ->
            case epdg_ikev2_codec:parse_redirect_target(Target) of
                {ok, Gw}    -> {redirect, Gw};
                {error, _}  -> delete_only
            end;
        _ ->
            delete_only
    end;
drain_action(_Data) ->
    delete_only.

%% Best-effort RFC 5685 REDIRECT to a still-established UE, sent as a
%% responder-initiated INFORMATIONAL (exchange type 37, Initiator flag
%% clear per RFC 7296 §2.2). Modeled on try_send_delete_informational/1:
%% requires the IKE keys, and any failure is logged at info and swallowed
%% so it can never crash or stall the FSM teardown.
-spec try_send_redirect_informational({1..3, binary()}, #data{}) -> ok.
try_send_redirect_informational({GwType, GwId},
                                #data{ike_keys = Keys,
                                      keys_params = KeyParams,
                                      initiator_spi = ISPI,
                                      responder_spi = RSPI,
                                      peer_ip = PeerIP,
                                      peer_port = PeerPort,
                                      message_id = MsgId} = Data)
  when is_map(Keys), is_map(KeyParams),
       is_integer(ISPI), is_integer(RSPI),
       is_tuple(PeerIP), is_integer(PeerPort) ->
    %% Active-session redirect: no nonce (the exchange is IKE-protected).
    RedirectData = epdg_ikev2_codec:encode_redirect_notify_data(GwType, GwId, <<>>),
    RedirectNotify = epdg_ikev2_codec:encode_notify_payload(
                       0, ?N_REDIRECT, <<>>, RedirectData),
    Hdr = #{initiator_spi     => ISPI,
            responder_spi     => RSPI,
            exchange_type_raw => 37,
            flags             => 16#00,
            message_id        => MsgId},
    try
        case encrypt_and_mirror(KeyParams, Keys, Hdr,
                                [{notify, RedirectNotify}], Data) of
            {ok, Bytes} ->
                catch ike_send(PeerIP, PeerPort, Bytes),
                epdg_metrics:inc(ike_redirects_sent_total),
                logger:info("Drain: IKEv2 REDIRECT informational sent "
                            "(~B bytes) gw_type=~B peer=~p:~p",
                            [byte_size(Bytes), GwType, PeerIP, PeerPort]),
                ok;
            {error, EncErr} ->
                logger:info("Drain: IKEv2 REDIRECT encode skipped: ~p", [EncErr]),
                ok
        end
    catch
        Class:CReason:_ ->
            logger:info("Drain: IKEv2 REDIRECT best-effort send failed: ~p:~p",
                        [Class, CReason]),
            ok
    end;
try_send_redirect_informational(_Gw, _Data) ->
    %% No keys yet (pre-auth) — nothing we can encrypt. Fall through to the
    %% normal DELETE path.
    ok.

handle_drain(State, Reason, #data{peer_ip = PeerIP, imsi = IMSI} = Data) ->
    case get(drain_scheduled) of
        true ->
            {keep_state, Data};
        _ ->
            Jitter = rand:uniform(?DRAIN_MAX_JITTER_MS + 1) - 1,
            erlang:send_after(Jitter, self(), drain_stop),
            put(drain_scheduled, true),
            logger:info("UE FSM drain scheduled state=~p reason=~p peer=~p "
                        "IMSI=~p jitter_ms=~B",
                        [State, Reason, PeerIP, IMSI, Jitter]),
            {keep_state, Data}
    end.

%% Best-effort IKEv2 INFORMATIONAL(DELETE) from the established state.
%% Requires the IKE keys to have been derived; silently no-ops otherwise.
%% The pod is about to terminate anyway, so any failure here is logged
%% at info level and swallowed — the UE will notice via DPD after its
%% next interval.
try_send_delete_informational(#data{ike_keys = Keys,
                                    keys_params = KeyParams,
                                    initiator_spi = ISPI,
                                    responder_spi = RSPI,
                                    peer_ip = PeerIP,
                                    peer_port = PeerPort,
                                    message_id = MsgId} = Data)
  when is_map(Keys), is_map(KeyParams),
       is_integer(ISPI), is_integer(RSPI),
       is_tuple(PeerIP), is_integer(PeerPort) ->
    %% We are the IKE SA responder initiating an INFORMATIONAL exchange
    %% to gracefully tear down the SA (RFC 7296 §1.4.1). Per §2.2 each
    %% side uses its own SK_e*/SK_a* regardless of exchange role; the
    %% encoder we pass `responder` to selects the responder-half keys,
    %% RFC 7296 §2.2: Initiator flag MUST be clear when sent by the
    %% original responder. We are the responder initiating this exchange.
    %% Exchange type 37 = INFORMATIONAL.
    DeletePayload = epdg_ikev2_codec:encode_delete_ike_payload(),
    Hdr = #{initiator_spi     => ISPI,
            responder_spi     => RSPI,
            exchange_type_raw => 37,
            flags             => 16#00,
            message_id        => MsgId},
    try
        case encrypt_and_mirror(KeyParams, Keys, Hdr,
                                [{delete, DeletePayload}], Data) of
            {ok, Bytes} ->
                catch ike_send(PeerIP, PeerPort, Bytes),
                logger:info("Drain: IKEv2 DELETE informational sent "
                            "(~B bytes) peer=~p:~p",
                            [byte_size(Bytes), PeerIP, PeerPort]),
                ok;
            {error, EncErr} ->
                logger:info("Drain: IKEv2 DELETE encode skipped: ~p", [EncErr]),
                ok
        end
    catch
        Class:CReason:_ ->
            logger:info("Drain: IKEv2 DELETE best-effort send failed: ~p:~p",
                        [Class, CReason]),
            ok
    end;
try_send_delete_informational(_Data) ->
    %% No keys yet (pre-auth) — nothing we can encrypt. The UE will
    %% time out its half-open IKE SA naturally.
    ok.

%%====================================================================
%% Session persistence (epdg_session_store) and crash restore
%%====================================================================

%% Persist the full session snapshot. No-op unless the session store is
%% enabled; the write itself is a fire-and-forget cast so signalling
%% never waits on Redis.
maybe_store_session(#data{responder_spi = RSPI} = Data)
  when is_integer(RSPI) ->
    case epdg_session_store:enabled() of
        true ->
            catch epdg_session_store:put_session(RSPI, session_snapshot(Data)),
            ok;
        false ->
            ok
    end;
maybe_store_session(_Data) ->
    ok.

%% Everything an established session needs to be rebuilt after a crash:
%% identity (IMSI/APN/NAI), the UE's outer endpoint, both IKE SPIs, the
%% IKE keys + crypto params (for DPD/INFORMATIONAL exchanges), the
%% responder message-id, the full child_sa (incl. the `reinstall' key
%% material), the S2b session + TEIDs, dedicated bearers, and the SWm
%% Diameter anchors (so the eventual teardown still sends a correct
%% STR). Handshake-only state (nonces, DH, EAP MSK, cached IKE_AUTH
%% response bytes) is deliberately NOT persisted — it is dead weight
%% and key material at rest.
%%
%% Mirrors data_from_snapshot/1; the roundtrip is pinned by
%% epdg_ue_fsm_snapshot_tests.
session_snapshot(#data{peer_ip = PeerIP, peer_port = PeerPort,
                       initiator_spi = ISPI, responder_spi = RSPI,
                       imsi = IMSI, apn = Apn, ue_nai = UeNai,
                       keys_params = KeyParams, ike_keys = Keys,
                       message_id = MsgId, mobike = Mobike,
                       redirect_supported = RedirSup,
                       ppk_id = PpkId, tunnel_id = TunnelId,
                       eap_next_id = EapNextId,
                       child_sa = ChildSA, pgw_session = PGW,
                       ue_inner_ip = InnerIp, ue_inner_ip6 = InnerIp6,
                       gtpu_teid_local = TeidLocal,
                       gtpu_teid_pgw = TeidPgw,
                       dedicated_bearers = Beds,
                       swm_session_id = SwmSess,
                       swm_dest_host = SwmHost}) ->
    #{peer_ip => PeerIP, peer_port => PeerPort,
      initiator_spi => ISPI, responder_spi => RSPI,
      imsi => IMSI, apn => Apn, ue_nai => UeNai,
      keys_params => KeyParams, ike_keys => Keys,
      message_id => MsgId, mobike => Mobike,
      redirect_supported => RedirSup,
      %% ike_keys already contain the PPK; the id is kept for the record.
      ppk_id => PpkId,
      tunnel_id => TunnelId,
      eap_next_id => EapNextId,
      child_sa => ChildSA, pgw_session => PGW,
      ue_inner_ip => InnerIp, ue_inner_ip6 => InnerIp6,
      gtpu_teid_local => TeidLocal, gtpu_teid_pgw => TeidPgw,
      dedicated_bearers => Beds,
      swm_session_id => SwmSess, swm_dest_host => SwmHost,
      stored_at => os:system_time(second)}.

%% Rebuild #data from a stored snapshot. Volatile and handshake-only
%% fields are reset: DPD starts clean, no return-routability check is
%% in flight, and there is no cached IKE_AUTH response to retransmit
%% (a UE still retransmitting its final IKE_AUTH across our crash gives
%% up on its own — it already has a working tunnel).
data_from_snapshot(S) when is_map(S) ->
    #data{peer_ip           = maps:get(peer_ip, S),
          peer_port         = maps:get(peer_port, S),
          initiator_spi     = maps:get(initiator_spi, S),
          responder_spi     = maps:get(responder_spi, S),
          imsi              = maps:get(imsi, S, undefined),
          apn               = maps:get(apn, S, undefined),
          ue_nai            = maps:get(ue_nai, S, undefined),
          keys_params       = maps:get(keys_params, S, undefined),
          ike_keys          = maps:get(ike_keys, S, undefined),
          message_id        = maps:get(message_id, S, 0),
          mobike            = maps:get(mobike, S, false) =:= true,
          redirect_supported = maps:get(redirect_supported, S, false) =:= true,
          ppk_id            = maps:get(ppk_id, S, undefined),
          tunnel_id         = maps:get(tunnel_id, S, undefined),
          eap_next_id       = maps:get(eap_next_id, S, 1),
          child_sa          = maps:get(child_sa, S, undefined),
          pgw_session       = maps:get(pgw_session, S, undefined),
          ue_inner_ip       = maps:get(ue_inner_ip, S, undefined),
          ue_inner_ip6      = maps:get(ue_inner_ip6, S, undefined),
          gtpu_teid_local   = maps:get(gtpu_teid_local, S, undefined),
          gtpu_teid_pgw     = maps:get(gtpu_teid_pgw, S, undefined),
          dedicated_bearers = maps:get(dedicated_bearers, S, #{}),
          swm_session_id    = maps:get(swm_session_id, S, undefined),
          swm_dest_host     = maps:get(swm_dest_host, S, undefined),
          dpd_failures      = 0,
          eap_done          = true,
          rr_pending        = undefined}.

%% Re-register the restored session's bearer(s) with the GTP-U
%% forwarder. The persisted local S2b-U TEID is passed as a hint and is
%% MANDATORY for downlink: the PGW-U keeps sending T-PDUs to the TEID it
%% learned at attach time, so a freshly allocated one would black-hole
%% every downlink packet.
restore_gtpu(#data{pgw_session = PGW, imsi = IMSI,
                   ue_inner_ip = InnerIp, ue_inner_ip6 = InnerIp6,
                   gtpu_teid_local = LocalU,
                   dedicated_bearers = Beds}) ->
    {PgwUIp, PgwUTeid} = pgw_u_from_resp(PGW),
    RegResult = (catch epdg_gtpu_forwarder:register_ue(#{
                     pgw_u_teid   => PgwUTeid,
                     pgw_u_ip     => PgwUIp,
                     ue_inner_ip  => InnerIp,
                     ue_inner_ip6 => InnerIp6,
                     imsi         => IMSI,
                     owner_pid    => self(),
                     local_teid_hint => LocalU})),
    case classify_register_ue_result(RegResult) of
        proceed ->
            ok;
        degraded ->
            logger:warning("Restore: GTP-U forwarder unavailable (~p) — "
                           "restoring without bearer registration "
                           "(degraded / dev mode) IMSI=~p",
                           [RegResult, IMSI]);
        _Reject ->
            %% A restored session whose uplink cannot be attributed is a
            %% dead tunnel; failing the restore lets the UE re-attach
            %% cleanly instead.
            error({restore_bearer_registration_failed, RegResult})
    end,
    maps:foreach(
      fun(_Ebi, Bearer) ->
              catch epdg_gtpu_forwarder:register_bearer(
                      #{default_teid => LocalU,
                        local_teid   => maps:get(local_u_teid, Bearer),
                        pgw_u_teid   => maps:get(pgw_u_teid, Bearer),
                        pgw_u_ip     => maps:get(pgw_u_ip, Bearer),
                        filters      => maps:get(filters, Bearer, [])})
      end, Beds),
    ok.

%% Bring the kernel XFRM state of a restored session back in line.
%%
%% Same-node restart (both SAs survived in the host kernel): ADOPT them
%% untouched — the surviving SAs carry the live ESP sequence counters,
%% and a re-install would reset the outbound counter to zero, which the
%% UE's anti-replay window then discards (dead downlink). Only the
%% ESP-SPI claim and the (idempotent) policies are re-asserted.
%%
%% Rescheduled to another node (kernel empty): RE-INSTALL the pair from
%% the persisted `reinstall' key material. The outbound sequence number
%% necessarily restarts at zero here; a UE that enforces strict ESP
%% anti-replay may drop downlink until DPD reaps the session and it
%% re-attaches — still no worse than losing the session outright.
restore_child_sas(#data{peer_ip = PeerIP, peer_port = PeerPort,
                        child_sa = ChildSA, imsi = IMSI,
                        ue_inner_ip = InnerIp, ue_inner_ip6 = InnerIp6},
                  ExistingSAs) ->
    case ChildSA of
        #{spi_in := SpiIn, spi_out := SpiOut,
          reinstall := #{peer_spi := PeerSPI, resp_spi := RespSPI,
                         suite := Suite, sk_ei := Ei, sk_ai := Ai,
                         sk_er := Er, sk_ar := Ar}} ->
            LocalOuter = local_outer_ip(),
            %% Ask for the mark the session had: an adopted inbound SA
            %% keeps writing it (KI-58).
            _ = epdg_srccheck:claim(self(), InnerIp, InnerIp6,
                                    maps:get(src_mark, ChildSA, undefined)),
            BothPresent =
                sets:is_element({PeerIP, LocalOuter, SpiIn}, ExistingSAs)
                andalso
                sets:is_element({LocalOuter, PeerIP, SpiOut}, ExistingSAs),
            %% SAs installed before the XFRM interface mode changed (first
            %% start of a release that binds them to the interface, or a
            %% switch back) cannot be adopted: an SA cannot change its
            %% if_id, and the old policies sit in the other policy scope.
            ModeChanged = epdg_config:get(xfrm_mode_changed, false) =:= true,
            case ModeChanged of
                true  -> delete_ue_policies(InnerIp, InnerIp6,
                                            #{other_mode => true});
                false -> ok
            end,
            case BothPresent andalso not ModeChanged of
                true ->
                    catch epdg_ue_registry:register_esp_spis(
                            SpiIn, SpiOut, self()),
                    Reqid = child_reqid(ChildSA),
                    catch epdg_ue_registry:register_esp_spis(
                            Reqid, Reqid, self()),
                    install_ue_policies(PeerIP, LocalOuter, Reqid,
                                        InnerIp, InnerIp6),
                    logger:notice("Restore: adopted surviving kernel SAs "
                                  "IMSI=~p spi_in=0x~8.16.0B",
                                  [IMSI, SpiIn]);
                false ->
                    install_child_sas(PeerIP, PeerPort, PeerSPI, RespSPI,
                                      Suite, Ei, Ai, Er, Ar,
                                      InnerIp, InnerIp6,
                                      child_reqid(ChildSA)),
                    logger:notice("Restore: re-installed kernel SAs "
                                  "IMSI=~p spi_in=0x~8.16.0B",
                                  [IMSI, SpiIn])
            end,
            ok;
        _ ->
            error({restore_missing_child_sa, IMSI})
    end.

%%====================================================================
%% Internal: certificate loading
%%====================================================================

load_ike_certificate() ->
    case {epdg_config:get(ike_cert_file, ""), epdg_config:get(ike_key_file, "")} of
        {"", _} ->
            logger:info("No IKE certificate file configured (EPDG_IKE_CERT_FILE)"),
            {undefined, undefined};
        {_, ""} ->
            logger:info("No IKE private key file configured (EPDG_IKE_KEY_FILE)"),
            {undefined, undefined};
        {CF, KF} ->
            load_ike_certificate(CF, KF)
    end.

load_ike_certificate(CF, KF) ->
    CertResult = epdg_ikev2_crypto:load_certificate_chain(CF),
    KeyResult  = epdg_ikev2_crypto:load_private_key(KF),
    case {CertResult, KeyResult} of
        {{ok, Chain}, {ok, PrivKey}} ->
            logger:info("IKE certificate loaded from ~s (~p certificates, ~p bytes)",
                        [CF, length(Chain), iolist_size(Chain)]),
            {Chain, PrivKey};
        {{error, CertErr}, _} ->
            logger:error("Failed to load IKE certificate ~s: ~p", [CF, CertErr]),
            {undefined, undefined};
        {_, {error, KeyErr}} ->
            logger:error("Failed to load IKE private key ~s: ~p", [KF, KeyErr]),
            {undefined, undefined}
    end.

%% Certificate and key for a UE (ADR-0045): those of its home PLMN when
%% EPDG_IKE_PLMN_CERT_DIR holds a directory for it, otherwise the default.
ike_certificate_for(IMSI, Default) ->
    plmn_certificate(epdg_config:get(ike_plmn_cert_dir, ""),
                     epdg_config:home_plmn_for_imsi(IMSI), Default).

plmn_certificate("", _HomePlmn, Default) ->
    Default;
plmn_certificate(_Dir, platform, Default) ->
    Default;
plmn_certificate(Dir, {Mcc, Mnc}, Default) ->
    PlmnDir = filename:join(Dir, Mcc ++ "-" ++ Mnc),
    case filelib:is_dir(PlmnDir) of
        false ->
            Default;
        true ->
            case load_ike_certificate(filename:join(PlmnDir, "tls.crt"),
                                      filename:join(PlmnDir, "tls.key")) of
                {undefined, undefined} ->
                    %% The UE will most likely reject the default
                    %% certificate; the error above says why.
                    logger:error("IKE certificate of PLMN ~s-~s unusable, "
                                 "sending the default certificate", [Mcc, Mnc]),
                    Default;
                Pair ->
                    Pair
            end
    end.

%%====================================================================
%% Test helpers
%%====================================================================

-ifdef(TEST).
%% Minimal #data constructor for the EUnit suite: only the fields
%% drain_action/1 inspects are meaningful.
-spec new_data_for_test(boolean()) -> #data{}.
new_data_for_test(RedirectSupported) ->
    #data{message_id = 0, redirect_supported = RedirectSupported}.
-endif.
