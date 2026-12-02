%%%-------------------------------------------------------------------
%%% @doc EUnit tests for the CREATE_CHILD_SA responder (KI-360).
%%%
%%% The tests play the UE against epdg_ue_fsm:established/3: they send
%%% encrypted requests and read the encrypted responses. The UE side
%%% derives its keys with its own prf+ below, not with epdg_ikev2_crypto,
%%% so a wrong derivation in the ePDG cannot agree with itself. What they
%%% protect: after a rekey the UE and the ePDG hold the same keys (or the
%%% tunnel is dead although both sides think it is up), a retransmitted
%%% request never rekeys twice, and deleting what was replaced never
%%% takes the session down.
%%% @end
%%%-------------------------------------------------------------------
-module(epdg_ue_fsm_rekey_tests).

-include_lib("eunit/include/eunit.hrl").

-define(UE_IP, {198, 51, 100, 7}).
-define(ISPI, 16#1111111111111111).
-define(RSPI, 16#2222222222222222).
-define(NEW_ISPI, 16#3333333333333333).
-define(ESP_IN,  16#0a0a0a0a).   %% ePDG inbound
-define(ESP_OUT, 16#0b0b0b0b).   %% ePDG outbound = UE inbound
-define(NEW_UE_ESP, 16#0c0c0c0c).

-define(N_INVALID_SYNTAX, 7).
-define(N_INVALID_KE_PAYLOAD, 17).
-define(N_NO_ADDITIONAL_SAS, 35).
-define(N_CHILD_SA_NOT_FOUND, 44).
-define(N_REKEY_SA, 16393).

%%====================================================================
%% Rekey of the IKE SA
%%====================================================================

%% RFC 7296 §2.18: SKEYSEED = prf(SK_d (old), g^ir (new) | Ni | Nr), the
%% keys from prf+(SKEYSEED, Ni | Nr | SPIi | SPIr) with the new SPIs. The
%% proof is a request under the UE's own new keys that the ePDG answers
%% under them.
ike_rekey_gives_both_sides_the_same_keys_test() ->
    with_env(fun() ->
        {Data1, New} = rekey_ike(established_data()),
        #{ispi := NewISPI, rspi := NewRSPI, keys := NewKeys} = New,
        %% Message IDs start again at 0 on the new IKE SA.
        Dpd = ue_request(NewKeys, NewISPI, NewRSPI, 37, 0, []),
        {keep_state, _, _} = cast(Dpd, Data1),
        {Hdr, []} = ue_read(NewKeys, sent()),
        ?assertMatch(#{initiator_spi := NewISPI, responder_spi := NewRSPI,
                       message_id := 0, is_response := true}, Hdr)
    end).

%% The session, not the IKE SA, owns the tunnel: after the rekey the new
%% responder SPI routes to the same process, and the tunnel keeps the id
%% it had towards lawful interception.
ike_rekey_moves_the_session_to_the_new_spi_test() ->
    with_env(fun() ->
        {Data1, #{rspi := NewRSPI}} = rekey_ike(established_data()),
        ?assertEqual({ok, self()}, epdg_ue_registry:lookup_by_spi(NewRSPI)),
        Snap = epdg_ue_fsm:session_snapshot(Data1),
        ?assertEqual(NewRSPI, maps:get(responder_spi, Snap)),
        ?assertEqual(?NEW_ISPI, maps:get(initiator_spi, Snap)),
        ?assertEqual(0, maps:get(message_id, Snap)),
        ?assertEqual(?RSPI, maps:get(tunnel_id, Snap)),
        %% The Child SA is inherited untouched (RFC 7296 §2.8).
        ?assertEqual(maps:get(child_sa, epdg_ue_fsm:session_snapshot(
                                          established_data())),
                     maps:get(child_sa, Snap))
    end).

%% RFC 7296 §2.1: a retransmit gets the same bytes. A second run would
%% make new keys while the UE already uses the first ones.
ike_rekey_retransmit_does_not_rekey_again_test() ->
    with_env(fun() ->
        Data0 = established_data(),
        Req = ike_rekey_request(1, 19, ue_dh(19)),
        {keep_state, Data1, _} = cast(Req, Data0),
        Resp = sent(),
        %% The retransmit arrives on the OLD IKE SA.
        {keep_state, Data2} = cast(Req, Data1),
        ?assertEqual(Resp, sent()),
        ?assertEqual(epdg_ue_fsm:session_snapshot(Data1),
                     epdg_ue_fsm:session_snapshot(Data2))
    end).

%% RFC 7296 §2.8: the UE deletes the old IKE SA. That DELETE must end the
%% old IKE SA only; before KI-360 every DELETE ended the session.
delete_of_the_old_ike_sa_keeps_the_session_test() ->
    with_env(fun() ->
        {Data1, #{rspi := NewRSPI}} = rekey_ike(established_data()),
        Del = ue_request(old_keys(), ?ISPI, ?RSPI, 37, 2,
                         [{delete, epdg_ikev2_codec:encode_delete_ike_payload()}]),
        {keep_state, _Data2, _} = cast(Del, Data1),
        {Hdr, []} = ue_read(old_keys(), sent()),
        ?assertMatch(#{responder_spi := ?RSPI, message_id := 2}, Hdr),
        ?assertEqual(error, epdg_ue_registry:lookup_by_spi(?RSPI)),
        ?assertEqual({ok, self()}, epdg_ue_registry:lookup_by_spi(NewRSPI))
    end).

%% ... while a DELETE of the current IKE SA still is the UE's detach.
delete_of_the_current_ike_sa_ends_the_session_test() ->
    with_env(fun() ->
        {Data1, #{ispi := NewISPI, rspi := NewRSPI, keys := NewKeys}} =
            rekey_ike(established_data()),
        Del = ue_request(NewKeys, NewISPI, NewRSPI, 37, 0,
                         [{delete, epdg_ikev2_codec:encode_delete_ike_payload()}]),
        ?assertMatch({stop, {shutdown, ue_delete}, _}, cast(Del, Data1))
    end).

%% RFC 7296 §1.3: a KE of a group other than the chosen one is answered
%% with INVALID_KE_PAYLOAD and the group to use; the IKE SA stays.
ike_rekey_with_the_wrong_group_names_the_right_one_test() ->
    with_env(fun() ->
        Data0 = established_data(),
        {Pub14, _} = epdg_ikev2_crypto:dh_generate(14),
        Req = ue_request(old_keys(), ?ISPI, ?RSPI, 36, 1,
                         [{sa, ike_proposal(?NEW_ISPI, 19)},
                          {nonce, nonce_i()},
                          {ke, epdg_ikev2_codec:encode_ke_payload(14, Pub14)}]),
        {keep_state, Data1, _} = cast(Req, Data0),
        {_, [#{type := notify, data := N}]} = ue_read(old_keys(), sent()),
        ?assertEqual(<<0, 0, ?N_INVALID_KE_PAYLOAD:16, 19:16>>, N),
        ?assertEqual(?RSPI, maps:get(responder_spi,
                                     epdg_ue_fsm:session_snapshot(Data1)))
    end).

%%====================================================================
%% Rekey of the Child SA
%%====================================================================

%% RFC 7296 §2.17: KEYMAT = prf+(SK_d, Ni | Nr), split into
%% SK_ei | SK_ai | SK_er | SK_ar. Wrong keys here mean ESP that neither
%% side can decrypt after a rekey that both saw succeed.
child_rekey_without_pfs_derives_keymat_from_the_nonces_test() ->
    with_env(fun() ->
        Data0 = established_data(),
        Req = child_rekey_request(1, ?ESP_OUT, esp_proposal(?NEW_UE_ESP, []), []),
        {keep_state, Data1, _} = cast(Req, Data0),
        {_, Payloads} = ue_read(old_keys(), sent()),
        {NewSpiIn, [], NonceR} = child_response(Payloads),
        ?assertEqual(error, epdg_ikev2_codec:find_payload(ke, Payloads)),
        assert_child_sa(Data1, NewSpiIn,
                        <<(nonce_i())/binary, NonceR/binary>>)
    end).

%% With a key exchange: KEYMAT = prf+(SK_d, g^ir (new) | Ni | Nr), and
%% the response names the group in its proposal.
child_rekey_with_pfs_mixes_in_the_new_shared_secret_test() ->
    with_env(fun() ->
        Data0 = established_data(),
        {UePub, UePriv} = ue_dh(19),
        Req = child_rekey_request(
                1, ?ESP_OUT, esp_proposal(?NEW_UE_ESP, [19]),
                [{ke, epdg_ikev2_codec:encode_ke_payload(19, UePub)}]),
        {keep_state, Data1, _} = cast(Req, Data0),
        {_, Payloads} = ue_read(old_keys(), sent()),
        {NewSpiIn, [19], NonceR} = child_response(Payloads),
        {ok, #{data := KeR}} = epdg_ikev2_codec:find_payload(ke, Payloads),
        {ok, {19, EpdgPub}} = epdg_ikev2_codec:decode_ke_payload(KeR),
        Shared = epdg_ikev2_crypto:dh_compute(19, EpdgPub, UePriv),
        assert_child_sa(Data1, NewSpiIn,
                        <<Shared/binary, (nonce_i())/binary, NonceR/binary>>)
    end).

%% The XFRM policies name the reqid of the first Child SA; the rekeyed
%% one must keep it or its packets match no policy.
child_rekey_keeps_the_policy_reqid_test() ->
    with_env(fun() ->
        {Data1, _} = rekey_child(established_data(), 1, ?ESP_OUT, ?NEW_UE_ESP),
        {Data2, _} = rekey_child(Data1, 2, ?NEW_UE_ESP, 16#0d0d0d0d),
        #{child_sa := CS} = epdg_ue_fsm:session_snapshot(Data2),
        ?assertEqual(?ESP_IN, epdg_ue_fsm:child_reqid(CS)),
        ?assert(epdg_ue_registry:esp_spi_claimed(?ESP_IN))
    end).

%% RFC 7296 §1.4.1: the UE deletes the old pair by its inbound SPI; the
%% ePDG answers with its own inbound SPI of that pair and keeps the
%% session. Before KI-360 this DELETE ended the session.
delete_of_the_replaced_child_sa_keeps_the_session_test() ->
    with_env(fun() ->
        {Data1, _} = rekey_child(established_data(), 1, ?ESP_OUT, ?NEW_UE_ESP),
        Del = ue_request(old_keys(), ?ISPI, ?RSPI, 37, 2,
                         [{delete, epdg_ikev2_codec:encode_delete_esp_payload(
                                     [?ESP_OUT])}]),
        {keep_state, _, _} = cast(Del, Data1),
        {_, [#{type := delete, data := D}]} = ue_read(old_keys(), sent()),
        ?assertEqual({esp, [?ESP_IN]}, epdg_ikev2_codec:decode_delete_payload(D))
    end).

%% A PDN connection has one Child SA; without it the tunnel is useless.
delete_of_the_only_child_sa_ends_the_session_test() ->
    with_env(fun() ->
        {Data1, _} = rekey_child(established_data(), 1, ?ESP_OUT, ?NEW_UE_ESP),
        Del = ue_request(old_keys(), ?ISPI, ?RSPI, 37, 2,
                         [{delete, epdg_ikev2_codec:encode_delete_esp_payload(
                                     [?NEW_UE_ESP])}]),
        ?assertMatch({stop, {shutdown, ue_delete}, _}, cast(Del, Data1))
    end).

%%====================================================================
%% Requests the ePDG refuses. Each gets an answer (RFC 7296 §2.1: before
%% KI-360 none did and the UE retransmitted until it gave up).
%%====================================================================

%% One PDN connection, one Child SA: no second one.
additional_child_sa_is_refused_test() ->
    with_env(fun() ->
        Req = ue_request(old_keys(), ?ISPI, ?RSPI, 36, 1,
                         [{sa, esp_proposal(?NEW_UE_ESP, [])},
                          {nonce, nonce_i()}, {tsi, ts()}, {tsr, ts()}]),
        {keep_state, Data1, _} = cast(Req, established_data()),
        ?assertEqual(<<0, 0, ?N_NO_ADDITIONAL_SAS:16>>, notify_of(sent())),
        assert_child_untouched(Data1)
    end).

%% RFC 7296 §2.25: N(REKEY_SA) for an SA that is not there.
rekey_of_an_unknown_child_sa_is_refused_test() ->
    with_env(fun() ->
        Req = child_rekey_request(1, 16#deadbeef,
                                  esp_proposal(?NEW_UE_ESP, []), []),
        {keep_state, Data1, _} = cast(Req, established_data()),
        ?assertEqual(<<3, 4, ?N_CHILD_SA_NOT_FOUND:16, 16#deadbeef:32>>,
                     notify_of(sent())),
        assert_child_untouched(Data1)
    end).

%% A proposal that asks for PFS with a group this ePDG has, and a KE of
%% another group: the answer names the group.
child_rekey_with_the_wrong_group_names_the_right_one_test() ->
    with_env(fun() ->
        {Pub14, _} = epdg_ikev2_crypto:dh_generate(14),
        Req = child_rekey_request(
                1, ?ESP_OUT, esp_proposal(?NEW_UE_ESP, [19]),
                [{ke, epdg_ikev2_codec:encode_ke_payload(14, Pub14)}]),
        {keep_state, Data1, _} = cast(Req, established_data()),
        ?assertEqual(<<0, 0, ?N_INVALID_KE_PAYLOAD:16, 19:16>>,
                     notify_of(sent())),
        assert_child_untouched(Data1)
    end).

%% A request without an SA payload is not a CREATE_CHILD_SA.
request_without_sa_is_invalid_syntax_test() ->
    with_env(fun() ->
        Req = ue_request(old_keys(), ?ISPI, ?RSPI, 36, 1, [{nonce, nonce_i()}]),
        {keep_state, _, _} = cast(Req, established_data()),
        ?assertEqual(<<0, 0, ?N_INVALID_SYNTAX:16>>, notify_of(sent()))
    end).

%% A recorded older request must not rekey again: it would replace the
%% Child SA the UE uses with one it knows nothing about.
replayed_older_request_is_ignored_test() ->
    with_env(fun() ->
        First = child_rekey_request(5, ?ESP_OUT, esp_proposal(?NEW_UE_ESP, []), []),
        {keep_state, Data1, _} = cast(First, established_data()),
        _ = sent(),
        Replay = child_rekey_request(4, ?NEW_UE_ESP,
                                     esp_proposal(16#0e0e0e0e, []), []),
        {keep_state, Data2} = cast(Replay, Data1),
        ?assertEqual(none, sent(100)),
        ?assertEqual(epdg_ue_fsm:session_snapshot(Data1),
                     epdg_ue_fsm:session_snapshot(Data2))
    end).

%% A request that does not authenticate changes nothing and is not
%% answered.
forged_request_is_ignored_test() ->
    with_env(fun() ->
        Wrong = (old_keys())#{sk_ai := binary:copy(<<9>>, 32)},
        Req = ue_request(Wrong, ?ISPI, ?RSPI, 36, 1,
                         [{sa, ike_proposal(?NEW_ISPI, 19)}, {nonce, nonce_i()}]),
        {keep_state, _} = cast(Req, established_data()),
        ?assertEqual(none, sent(100))
    end).

%%====================================================================
%% Pure helpers of the FSM and the codec
%%====================================================================

delete_targets_test() ->
    Ike = #{type => delete, data => epdg_ikev2_codec:encode_delete_ike_payload()},
    Esp = fun(L) -> #{type => delete,
                      data => epdg_ikev2_codec:encode_delete_esp_payload(L)} end,
    ?assertEqual(none, epdg_ue_fsm:delete_targets([])),
    ?assertEqual(ike, epdg_ue_fsm:delete_targets([Ike])),
    ?assertEqual({esp, [1, 2, 3]},
                 epdg_ue_fsm:delete_targets([Esp([1, 2]), Esp([3])])),
    %% Anything that also deletes the IKE SA deletes everything.
    ?assertEqual(ike, epdg_ue_fsm:delete_targets([Esp([1]), Ike])),
    %% An unreadable Delete payload ends the session, as it always did.
    ?assertEqual(ike, epdg_ue_fsm:delete_targets(
                        [#{type => delete, data => <<3, 4, 2:16, 1:32>>}])).

%% No KE: fine when the proposal does not insist on a group.
child_ke_without_key_exchange_test() ->
    ?assertEqual({ok, none}, epdg_ue_fsm:child_ke(error, [])),
    ?assertEqual({ok, none}, epdg_ue_fsm:child_ke(error, [0, 19])),
    ?assertEqual({error, invalid_syntax}, epdg_ue_fsm:child_ke(error, [19])).

%% A KE although the proposal offers no group this ePDG has.
child_ke_without_usable_group_test() ->
    Ke = {ok, #{data => epdg_ikev2_codec:encode_ke_payload(19, <<0:512>>)}},
    ?assertEqual({error, no_proposal_chosen}, epdg_ue_fsm:child_ke(Ke, [])),
    ?assertEqual({error, no_proposal_chosen}, epdg_ue_fsm:child_ke(Ke, [0, 1])).

child_dh_groups_test() ->
    ?assertEqual([19, 14, 0],
                 epdg_ikev2_codec:child_dh_groups(
                   esp_proposal(?NEW_UE_ESP, [19, 14, 0]), 1)),
    ?assertEqual([], epdg_ikev2_codec:child_dh_groups(
                       esp_proposal(?NEW_UE_ESP, []), 1)),
    ?assertEqual([], epdg_ikev2_codec:child_dh_groups(
                       esp_proposal(?NEW_UE_ESP, [19]), 2)).

%%====================================================================
%% The UE
%%====================================================================

%% Run an IKE SA rekey; returns the FSM data and the UE's new IKE SA.
rekey_ike(Data0) ->
    {UePub, UePriv} = Dh = ue_dh(19),
    {keep_state, Data1, _} = cast(ike_rekey_request(1, 19, Dh), Data0),
    {Hdr, Payloads} = ue_read(old_keys(), sent()),
    %% The response belongs to the old IKE SA.
    ?assertMatch(#{responder_spi := ?RSPI, exchange_type := create_child_sa,
                   message_id := 1}, Hdr),
    _ = UePub,
    {ok, #{data := SaR}} = epdg_ikev2_codec:find_payload(sa, Payloads),
    {ok, [#{protocol_id := 1, spi := <<NewRSPI:64>>}]} =
        epdg_ikev2_codec:decode_sa_payload(SaR),
    {ok, #{data := NonceR}} = epdg_ikev2_codec:find_payload(nonce, Payloads),
    {ok, #{data := KeR}} = epdg_ikev2_codec:find_payload(ke, Payloads),
    {ok, {19, EpdgPub}} = epdg_ikev2_codec:decode_ke_payload(KeR),
    Shared = epdg_ikev2_crypto:dh_compute(19, EpdgPub, UePriv),
    SKEYSEED = prf(maps:get(sk_d, old_keys()),
                   <<Shared/binary, (nonce_i())/binary, NonceR/binary>>),
    <<D:32/binary, Ai:32/binary, Ar:32/binary, Ei:32/binary, Er:32/binary,
      Pi:32/binary, Pr:32/binary>> =
        prf_plus(SKEYSEED, <<(nonce_i())/binary, NonceR/binary,
                             ?NEW_ISPI:64, NewRSPI:64>>, 7 * 32),
    {Data1, #{ispi => ?NEW_ISPI, rspi => NewRSPI,
              keys => #{sk_d => D, sk_ai => Ai, sk_ar => Ar, sk_ei => Ei,
                        sk_er => Er, sk_pi => Pi, sk_pr => Pr}}}.

ike_rekey_request(MsgId, Group, {UePub, _UePriv}) ->
    ue_request(old_keys(), ?ISPI, ?RSPI, 36, MsgId,
               [{sa, ike_proposal(?NEW_ISPI, Group)},
                {nonce, nonce_i()},
                {ke, epdg_ikev2_codec:encode_ke_payload(Group, UePub)}]).

rekey_child(Data0, MsgId, OldUeSpi, NewUeSpi) ->
    Req = child_rekey_request(MsgId, OldUeSpi, esp_proposal(NewUeSpi, []), []),
    {keep_state, Data1, _} = cast(Req, Data0),
    {_, Payloads} = ue_read(old_keys(), sent()),
    {Data1, child_response(Payloads)}.

child_rekey_request(MsgId, RekeySpi, SaBody, Ke) ->
    ue_request(old_keys(), ?ISPI, ?RSPI, 36, MsgId,
               [{notify, epdg_ikev2_codec:encode_notify_payload(
                           3, ?N_REKEY_SA, <<RekeySpi:32>>, <<>>)},
                {sa, SaBody}, {nonce, nonce_i()}]
               ++ Ke ++ [{tsi, ts()}, {tsr, ts()}]).

%% {ePDG's new inbound SPI, DH groups in the answered proposal, Nr}
child_response(Payloads) ->
    {ok, #{data := SaR}} = epdg_ikev2_codec:find_payload(sa, Payloads),
    {ok, [#{protocol_id := 3, number := 1, spi := <<SpiIn:32>>}]} =
        epdg_ikev2_codec:decode_sa_payload(SaR),
    {ok, #{data := NonceR}} = epdg_ikev2_codec:find_payload(nonce, Payloads),
    ?assertMatch({ok, _}, epdg_ikev2_codec:find_payload(tsi, Payloads)),
    ?assertMatch({ok, _}, epdg_ikev2_codec:find_payload(tsr, Payloads)),
    {SpiIn, epdg_ikev2_codec:child_dh_groups(SaR, 1), NonceR}.

%% The Child SA the ePDG now holds has the SPIs of the exchange and the
%% keys the UE computes from Seed.
assert_child_sa(Data, NewSpiIn, Seed) ->
    <<Ei:32/binary, Ai:32/binary, Er:32/binary, Ar:32/binary>> =
        prf_plus(maps:get(sk_d, old_keys()), Seed, 128),
    #{child_sa := #{spi_in := SpiIn, spi_out := SpiOut, reinstall := R}} =
        epdg_ue_fsm:session_snapshot(Data),
    ?assertEqual({NewSpiIn, ?NEW_UE_ESP}, {SpiIn, SpiOut}),
    ?assertNotEqual(?ESP_IN, SpiIn),
    ?assertEqual({Ei, Ai, Er, Ar},
                 {maps:get(sk_ei, R), maps:get(sk_ai, R),
                  maps:get(sk_er, R), maps:get(sk_ar, R)}).

assert_child_untouched(Data) ->
    ?assertEqual(maps:get(child_sa, epdg_ue_fsm:session_snapshot(
                                      established_data())),
                 maps:get(child_sa, epdg_ue_fsm:session_snapshot(Data))).

notify_of(Bin) ->
    {_, [#{type := notify, data := N}]} = ue_read(old_keys(), Bin),
    N.

%% The UE encrypts with SK_ei/SK_ai and reads SK_er/SK_ar; the codec's
%% two directions are the ePDG's, so the UE hands it swapped keys.
ue_request(Keys, ISPI, RSPI, ExType, MsgId, Chain) ->
    {ok, Bin} = epdg_ikev2_crypto:encode_encrypted_message(
                  key_params(), swap(Keys), responder,
                  #{initiator_spi => ISPI, responder_spi => RSPI,
                    exchange_type_raw => ExType, flags => 16#08,
                    message_id => MsgId}, Chain),
    Bin.

ue_read(_Keys, none) ->
    error(no_response);
ue_read(Keys, Bin) ->
    {ok, #{header := Hdr, payloads := Payloads}} =
        epdg_ikev2_crypto:decode_encrypted_message(
          key_params(), swap(Keys), initiator, Bin),
    {Hdr, Payloads}.

swap(#{sk_ei := Ei, sk_ai := Ai, sk_er := Er, sk_ar := Ar} = K) ->
    K#{sk_ei := Er, sk_ai := Ar, sk_er := Ei, sk_ar := Ai}.

cast(Bin, Data) ->
    {ok, Hdr} = epdg_ikev2_codec:decode_header(Bin),
    epdg_ue_fsm:established(
      cast, {ikev2, Hdr#{from_ip => ?UE_IP, from_port => 4500,
                         local_port => 4500}, Bin, 4500}, Data).

ue_dh(Group) -> epdg_ikev2_crypto:dh_generate(Group).

nonce_i() -> binary:copy(<<16#a5>>, 32).

%% PRF_HMAC_SHA2_256 and prf+ (RFC 7296 §2.13), on purpose not the
%% ePDG's own.
prf(Key, Data) -> crypto:mac(hmac, sha256, Key, Data).

prf_plus(Key, Seed, Len) -> prf_plus(Key, Seed, Len, <<>>, <<>>, 1).

prf_plus(_Key, _Seed, Len, Acc, _Prev, _N) when byte_size(Acc) >= Len ->
    binary:part(Acc, 0, Len);
prf_plus(Key, Seed, Len, Acc, Prev, N) ->
    T = prf(Key, <<Prev/binary, Seed/binary, N>>),
    prf_plus(Key, Seed, Len, <<Acc/binary, T/binary>>, T, N + 1).

%%--------------------------------------------------------------------
%% Proposals: IKE AES-CBC-256 / PRF-HMAC-SHA2-256 / HMAC-SHA2-256-128 /
%% one DH group; ESP AES-CBC-256 / HMAC-SHA2-256-128 / no ESN, with the
%% given DH groups.
%%--------------------------------------------------------------------

ike_proposal(Spi, Group) ->
    proposal(1, <<Spi:64>>,
             [encr(), transform(2, 5), transform(3, 12), transform(4, Group)]).

esp_proposal(Spi, Groups) ->
    proposal(3, <<Spi:32>>,
             [encr(), transform(3, 12)] ++ [transform(4, G) || G <- Groups]
             ++ [transform(5, 0)]).

encr() -> {1, 12, <<1:1, 14:15, 256:16>>}.
transform(Type, Id) -> {Type, Id, <<>>}.

proposal(Proto, Spi, Transforms) ->
    Last = length(Transforms),
    TBin = << <<(case I of Last -> 0; _ -> 3 end), 0,
                (8 + byte_size(A)):16, T, 0, Id:16, A/binary>>
              || {I, {T, Id, A}} <- lists:zip(lists:seq(1, Last), Transforms) >>,
    Len = 8 + byte_size(Spi) + byte_size(TBin),
    <<0, 0, Len:16, 1, Proto, (byte_size(Spi)), Last, Spi/binary, TBin/binary>>.

ts() ->
    epdg_ikev2_codec:encode_ts_payload(
      [#{ts_type => ipv4_addr_range, ip_protocol => 0,
         start_port => 0, end_port => 65535,
         start_addr => {0, 0, 0, 0}, end_addr => {255, 255, 255, 255}}]).

%%--------------------------------------------------------------------
%% An established session, as epdg_session_restore would rebuild it
%%--------------------------------------------------------------------

key_params() ->
    {ok, Proposals} = epdg_ikev2_codec:decode_sa_payload(ike_proposal(?ISPI, 19)),
    {ok, Suite} = epdg_ikev2_codec:select_proposal(Proposals),
    {ok, KeyParams} = epdg_ikev2_codec:keys_params_for_suite(Suite),
    KeyParams.

old_keys() ->
    Key = fun(B) -> binary:copy(<<B>>, 32) end,
    #{sk_d => Key(1), sk_ai => Key(2), sk_ar => Key(3), sk_ei => Key(4),
      sk_er => Key(5), sk_pi => Key(6), sk_pr => Key(7)}.

established_data() ->
    Suite = #{},
    epdg_ue_fsm:data_from_snapshot(
      #{peer_ip => ?UE_IP, peer_port => 4500,
        initiator_spi => ?ISPI, responder_spi => ?RSPI,
        imsi => <<"262240000099108">>, apn => <<"ims">>,
        keys_params => (key_params())#{spi_i => <<?ISPI:64>>,
                                       spi_r => <<?RSPI:64>>},
        ike_keys => old_keys(),
        message_id => 3,
        ue_inner_ip => {10, 46, 0, 34},
        child_sa => #{spi_in => ?ESP_IN, spi_out => ?ESP_OUT, suite => Suite,
                      reinstall => #{peer_spi => <<?ESP_OUT:32>>,
                                     resp_spi => <<?ESP_IN:32>>,
                                     suite => Suite,
                                     sk_ei => <<8>>, sk_ai => <<9>>,
                                     sk_er => <<10>>, sk_ar => <<11>>,
                                     ue_inner_ip => {10, 46, 0, 34},
                                     ue_inner_ip6 => undefined}}}).

%%--------------------------------------------------------------------
%% Environment: the session registry, the metrics table and a listener
%% that hands every sent datagram to the test. No kernel: the XFRM calls
%% fail in the FSM's own catch, which only logs.
%%--------------------------------------------------------------------

with_env(Fun) ->
    epdg_metrics:init(),
    {ok, Registry} = epdg_ue_registry:start_link(),
    Test = self(),
    Listener = spawn_link(fun() ->
                                  register(epdg_ikev2_listener, self()),
                                  Test ! listener_up,
                                  listener(Test)
                          end),
    receive listener_up -> ok end,
    try
        Fun()
    after
        lists:foreach(
          fun(Pid) ->
                  unlink(Pid),
                  Ref = monitor(process, Pid),
                  exit(Pid, kill),
                  receive {'DOWN', Ref, process, Pid, _} -> ok end
          end, [Listener, Registry]),
        flush()
    end.

listener(Test) ->
    receive
        {'$gen_call', From, {send, _IP, _Port, _FromPort, Bin}} ->
            Test ! {sent, Bin},
            gen_server:reply(From, ok);
        {'$gen_call', From, _Other} ->
            gen_server:reply(From, {error, not_supported})
    end,
    listener(Test).

sent() -> sent(2000).

sent(Timeout) ->
    receive {sent, Bin} -> Bin after Timeout -> none end.

flush() ->
    receive {sent, _} -> flush() after 0 -> ok end.
