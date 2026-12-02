%%%-------------------------------------------------------------------
%%% @doc EUnit tests for the RFC 8784 responder decisions (ADR-0070).
%%%
%%% One test per row of RFC 8784 §3 table 1, plus the row ADR-0070
%%% adds. The decision is what stands between a UE and a tunnel that is
%%% or is not quantum-safe: "required" must never yield a tunnel without
%%% a PPK, a known PPK must never be bypassed with NO_PPK_AUTH, and a
%%% key-delivery fault must never turn into a silent fallback.
%%% @end
%%%-------------------------------------------------------------------
-module(epdg_ue_fsm_ppk_tests).

-include_lib("eunit/include/eunit.hrl").

-define(ID, <<2, "site-a">>).
-define(PPK, <<"0123456789abcdef0123456789abcdef">>).
-define(NO_PPK_AUTH, <<"auth data computed without a PPK">>).

known(?ID) -> {ok, ?PPK}.
unknown(_) -> not_found.
faulty(_)  -> {error, {kme_http_status, 503}}.
never(_)   -> error(store_must_not_be_asked).

decide(Mode, UsePpk, Id, NoPpkAuth, Lookup) ->
    epdg_ue_fsm:ppk_decide(Mode, UsePpk, Id, NoPpkAuth, Lookup).

%% IKE_SA_INIT: USE_PPK is only confirmed when the UE sent it and this
%% ePDG uses PPKs. A disabled ePDG must look like one without RFC 8784.
use_ppk_is_confirmed_only_when_enabled_test() ->
    ?assertEqual(false, epdg_ue_fsm:ppk_offer(true, disabled)),
    ?assertEqual(true,  epdg_ue_fsm:ppk_offer(true, optional)),
    ?assertEqual(true,  epdg_ue_fsm:ppk_offer(true, required)),
    ?assertEqual(false, epdg_ue_fsm:ppk_offer(false, optional)),
    ?assertEqual(false, epdg_ue_fsm:ppk_offer(false, required)).

%% Rows 1 and 2: no USE_PPK, PPK not mandatory -> standard IKEv2. The
%% store is not asked even if the UE sends a stray PPK_IDENTITY.
no_use_ppk_and_optional_is_standard_test() ->
    ?assertEqual(standard, decide(optional, false, undefined, undefined, fun never/1)),
    ?assertEqual(standard, decide(disabled, false, ?ID, undefined, fun never/1)).

%% Row 3: no USE_PPK, PPK mandatory -> abort.
no_use_ppk_and_required_is_rejected_test() ->
    ?assertEqual({reject, use_ppk_not_exchanged},
                 decide(required, false, undefined, undefined, fun never/1)).

%% Row 7: USE_PPK and a configured PPK -> use it, whatever else came.
known_ppk_is_used_test() ->
    ?assertEqual({ppk, ?ID, ?PPK}, decide(optional, true, ?ID, undefined, fun known/1)),
    ?assertEqual({ppk, ?ID, ?PPK}, decide(required, true, ?ID, undefined, fun known/1)).

known_ppk_is_not_bypassed_by_no_ppk_auth_test() ->
    ?assertEqual({ppk, ?ID, ?PPK},
                 decide(optional, true, ?ID, ?NO_PPK_AUTH, fun known/1)).

%% Row 6: unknown PPK, NO_PPK_AUTH, optional -> standard IKEv2 with the
%% NO_PPK_AUTH data.
unknown_ppk_falls_back_when_optional_test() ->
    ?assertEqual({fallback, ?NO_PPK_AUTH},
                 decide(optional, true, ?ID, ?NO_PPK_AUTH, fun unknown/1)).

%% Row 5: the same with PPK mandatory -> abort.
unknown_ppk_is_rejected_when_required_test() ->
    ?assertEqual({reject, unknown_ppk_id},
                 decide(required, true, ?ID, ?NO_PPK_AUTH, fun unknown/1)).

%% Row 4: unknown PPK and no NO_PPK_AUTH -> abort.
unknown_ppk_without_no_ppk_auth_is_rejected_test() ->
    ?assertEqual({reject, unknown_ppk_id},
                 decide(optional, true, ?ID, undefined, fun unknown/1)).

%% §3: USE_PPK was exchanged but the UE sent no PPK_IDENTITY -> abort.
missing_ppk_identity_is_rejected_test() ->
    ?assertEqual({reject, ppk_identity_missing},
                 decide(optional, true, undefined, ?NO_PPK_AUTH, fun never/1)).

%% ADR-0070: a KME fault is not "unknown PPK". No fallback, in any mode.
key_delivery_fault_never_falls_back_test() ->
    ?assertMatch({reject, {ppk_unavailable, _}},
                 decide(optional, true, ?ID, ?NO_PPK_AUTH, fun faulty/1)),
    ?assertMatch({reject, {ppk_unavailable, _}},
                 decide(required, true, ?ID, undefined, fun faulty/1)).

%% The notification data is what follows the SPI; PPK_IDENTITY has
%% protocol ID 0 and no SPI (RFC 8784 §3).
notify_data_test() ->
    Payloads = [#{type => idi, data => <<1, 2, 3>>},
                #{type => notify, data => <<0, 0, 16436:16, 2, "site-a">>},
                #{type => notify, data => <<0, 0, 16437:16, "auth">>},
                #{type => notify, data => <<1, 4, 16400:16, 9, 9, 9, 9, "x">>}],
    ?assertEqual(?ID, epdg_ue_fsm:notify_data(16436, Payloads)),
    ?assertEqual(<<"auth">>, epdg_ue_fsm:notify_data(16437, Payloads)),
    ?assertEqual(<<"x">>, epdg_ue_fsm:notify_data(16400, Payloads)),
    ?assertEqual(undefined, epdg_ue_fsm:notify_data(16435, Payloads)).

%% RFC 8784 §6: below 256 bits the SA is not quantum-safe even with a
%% PPK; the operator must see that in the log.
weak_suite_is_detected_test() ->
    ?assertEqual(false, epdg_ue_fsm:ppk_weak_suite(#{prf => sha256, enc_key_len => 32})),
    ?assertEqual(true,  epdg_ue_fsm:ppk_weak_suite(#{prf => sha256, enc_key_len => 16})),
    ?assertEqual(true,  epdg_ue_fsm:ppk_weak_suite(#{prf => aes128_xcbc, enc_key_len => 32})),
    ?assertEqual(true,  epdg_ue_fsm:ppk_weak_suite(#{prf => sha, enc_key_len => 32})).
