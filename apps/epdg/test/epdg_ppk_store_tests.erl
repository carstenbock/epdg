%%%-------------------------------------------------------------------
%%% @doc EUnit tests for the PPK store (RFC 8784, ADR-0070).
%%%
%%% The PPK_ID arrives from an unauthenticated UE and selects a file or
%%% a KME request, so the store must refuse everything that is not a
%%% plain identifier. A PPK that is too weak, and a KME fault, must be
%%% an error and not "unknown": "unknown" lets a UE fall back to an SA
%%% without a PPK.
%%% @end
%%%-------------------------------------------------------------------
-module(epdg_ppk_store_tests).

-include_lib("eunit/include/eunit.hrl").

-define(KEY, <<"0123456789abcdef0123456789abcdef">>).
-define(KEY_ID, "550e8400-e29b-41d4-a716-446655440000").

with_dir(Fun) ->
    Dir = filename:join("/tmp", "epdg_ppk_" ++
                        integer_to_list(erlang:unique_integer([positive]))),
    ok = filelib:ensure_dir(filename:join([Dir, "ppk", "x"])),
    %% A secret one level above the PPK directory.
    ok = file:write_file(filename:join(Dir, "outside"), base64:encode(?KEY)),
    PpkDir = filename:join(Dir, "ppk"),
    ok = file:write_file(filename:join(PpkDir, "site-a"),
                         [base64:encode(?KEY), "\n"]),
    ok = file:write_file(filename:join(PpkDir, "short"),
                         base64:encode(<<"only 16 bytes!!!">>)),
    ok = file:write_file(filename:join(PpkDir, "garbage"), <<"***">>),
    Fun(PpkDir).

static_known_id_test() ->
    with_dir(fun(Dir) ->
        ?assertEqual({ok, ?KEY}, epdg_ppk_store:lookup_static(<<"site-a">>, Dir))
    end).

static_unknown_id_test() ->
    with_dir(fun(Dir) ->
        ?assertEqual(not_found, epdg_ppk_store:lookup_static(<<"site-b">>, Dir))
    end).

static_id_cannot_leave_the_directory_test_() ->
    [?_test(with_dir(fun(Dir) ->
        ?assertEqual(not_found, epdg_ppk_store:lookup_static(Id, Dir))
     end))
     || Id <- [<<"../outside">>, <<"..">>, <<".">>, <<"/etc/passwd">>,
               <<"a/b">>, <<"site-a", 0>>, <<>>, binary:copy(<<"a">>, 129)]].

%% RFC 8784 §6: at least 256 bits. A weaker key would give a tunnel that
%% claims to be quantum-safe and is not.
static_short_key_is_an_error_test() ->
    with_dir(fun(Dir) ->
        ?assertEqual({error, ppk_too_short},
                     epdg_ppk_store:lookup_static(<<"short">>, Dir))
    end).

static_broken_file_is_an_error_test() ->
    with_dir(fun(Dir) ->
        ?assertEqual({error, ppk_not_base64},
                     epdg_ppk_store:lookup_static(<<"garbage">>, Dir))
    end).

%% Only PPK_ID_FIXED (type 2) is supported; PPK_ID_OPAQUE (1) is unknown.
opaque_and_empty_ids_are_unknown_test() ->
    ?assertEqual(not_found, epdg_ppk_store:lookup(<<1, "site-a">>)),
    ?assertEqual(not_found, epdg_ppk_store:lookup(<<>>)).

%%====================================================================
%% qkd014: "<master SAE ID>:<key ID>"
%%====================================================================

kme(Result) ->
    Self = self(),
    fun(Sae, KeyId) -> Self ! {kme_called, Sae, KeyId}, Result end.

kme_called() ->
    receive {kme_called, Sae, KeyId} -> {Sae, KeyId} after 0 -> no end.

qkd_fetches_from_the_named_master_sae_test() ->
    ?assertEqual({ok, ?KEY},
                 epdg_ppk_store:lookup_qkd(<<"sae-1:", ?KEY_ID>>,
                                           [<<"sae-1">>], kme({ok, ?KEY}))),
    ?assertEqual({<<"sae-1">>, <<?KEY_ID>>}, kme_called()).

%% The allow-list keeps a UE from making the ePDG ask the KME for the
%% keys of an SAE it has no business with.
qkd_sae_outside_the_allow_list_is_not_asked_test() ->
    ?assertEqual(not_found,
                 epdg_ppk_store:lookup_qkd(<<"sae-2:", ?KEY_ID>>,
                                           [<<"sae-1">>], kme({ok, ?KEY}))),
    ?assertEqual(no, kme_called()).

qkd_malformed_ids_are_not_asked_test_() ->
    [?_test(begin
        ?assertEqual(not_found,
                     epdg_ppk_store:lookup_qkd(Id, [<<"sae-1">>, <<"sae/1">>],
                                               kme({ok, ?KEY}))),
        ?assertEqual(no, kme_called())
     end)
     || Id <- [<<?KEY_ID>>, <<":", ?KEY_ID>>, <<"sae-1:not-a-uuid">>,
               <<"sae-1:550e8400-e29b-41d4-a716-44665544000g">>,
               <<"sae/1:", ?KEY_ID>>, <<"sae-1">>, <<>>]].

%% A KME fault must not look like "no PPK" (fail closed, ADR-0070).
qkd_kme_fault_stays_an_error_test() ->
    ?assertEqual({error, kme_down},
                 epdg_ppk_store:lookup_qkd(<<"sae-1:", ?KEY_ID>>, [<<"sae-1">>],
                                           kme({error, kme_down}))),
    ?assertEqual(not_found,
                 epdg_ppk_store:lookup_qkd(<<"sae-1:", ?KEY_ID>>, [<<"sae-1">>],
                                           kme(not_found))).

qkd_short_key_is_an_error_test() ->
    ?assertEqual({error, ppk_too_short},
                 epdg_ppk_store:lookup_qkd(<<"sae-1:", ?KEY_ID>>, [<<"sae-1">>],
                                           kme({ok, <<"16 bytes of key!">>}))).
