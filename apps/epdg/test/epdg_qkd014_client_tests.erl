%%%-------------------------------------------------------------------
%%% @doc EUnit tests for the ETSI GS QKD 014 key delivery client.
%%%
%%% The client decides whether a UE's tunnel gets a quantum-safe key.
%%% Three outcomes must stay apart: the key (use it), "the KME has no
%%% such key" (the UE may fall back if the policy allows), and any KME
%%% or transport fault (fail the attach: an outage must not downgrade
%%% tunnels silently). And the key must only come from the real KME.
%%% @end
%%%-------------------------------------------------------------------
-module(epdg_qkd014_client_tests).

-include_lib("eunit/include/eunit.hrl").

-define(SAE, <<"sae-ue-1">>).
-define(KEY_ID, <<"550e8400-e29b-41d4-a716-446655440000">>).
-define(KEY, <<"0123456789abcdef0123456789abcdef">>).

container() ->
    jsx:encode(#{<<"keys">> => [#{<<"key_ID">> => ?KEY_ID,
                                  <<"key">> => base64:encode(?KEY)}]}).

with_kme(Reply, Fun) ->
    epdg_metrics:init(),
    Kme = qkd_kme_stub:start(Reply),
    try Fun(qkd_kme_stub:client_opts(Kme), Kme)
    after qkd_kme_stub:stop()
    end.

%% Clause 5.4: POST .../{master_SAE_ID}/dec_keys with the Key IDs format.
delivers_the_key_test() ->
    with_kme({200, container()}, fun(Opts, _) ->
        ?assertEqual({ok, ?KEY},
                     epdg_qkd014_client:get_key(?SAE, ?KEY_ID, Opts)),
        #{method := M, path := P, body := B} = qkd_kme_stub:last_request(),
        ?assertEqual(<<"POST">>, M),
        ?assertEqual(<<"/api/v1/keys/sae-ue-1/dec_keys">>, P),
        ?assertEqual(#{<<"key_IDs">> => [#{<<"key_ID">> => ?KEY_ID}]},
                     jsx:decode(B, [return_maps]))
    end).

%% Clause 6.4: unknown or already delivered keys are a 400 with this
%% message. Only this case is "no such PPK".
unknown_key_is_not_found_test() ->
    Body = jsx:encode(#{<<"message">> =>
        <<"one or more keys specified are not found on KME">>}),
    with_kme({400, Body}, fun(Opts, _) ->
        ?assertEqual(not_found,
                     epdg_qkd014_client:get_key(?SAE, ?KEY_ID, Opts))
    end).

other_bad_request_is_an_error_test() ->
    Body = jsx:encode(#{<<"message">> => <<"bad request format">>}),
    with_kme({400, Body}, fun(Opts, _) ->
        ?assertMatch({error, {kme_bad_request, _}},
                     epdg_qkd014_client:get_key(?SAE, ?KEY_ID, Opts))
    end).

kme_fault_is_an_error_test() ->
    with_kme({503, jsx:encode(#{<<"message">> => <<"key data access error">>})},
             fun(Opts, _) ->
        Before = epdg_metrics:get(qkd_key_errors_total),
        ?assertEqual({error, {kme_http_status, 503}},
                     epdg_qkd014_client:get_key(?SAE, ?KEY_ID, Opts)),
        ?assertEqual(Before + 1, epdg_metrics:get(qkd_key_errors_total))
    end).

unauthorized_is_an_error_test() ->
    with_kme({401, <<>>}, fun(Opts, _) ->
        ?assertEqual({error, kme_unauthorized},
                     epdg_qkd014_client:get_key(?SAE, ?KEY_ID, Opts))
    end).

broken_json_is_an_error_test() ->
    with_kme({200, <<"{\"keys\": [">>}, fun(Opts, _) ->
        ?assertEqual({error, kme_bad_response},
                     epdg_qkd014_client:get_key(?SAE, ?KEY_ID, Opts))
    end).

%% A KME that answers with another key ID must not hand us a key for
%% this SA.
other_key_id_is_an_error_test() ->
    Body = jsx:encode(#{<<"keys">> => [#{
        <<"key_ID">> => <<"00000000-0000-0000-0000-000000000000">>,
        <<"key">> => base64:encode(?KEY)}]}),
    with_kme({200, Body}, fun(Opts, _) ->
        ?assertEqual({error, kme_key_id_mismatch},
                     epdg_qkd014_client:get_key(?SAE, ?KEY_ID, Opts))
    end).

slow_kme_times_out_test() ->
    with_kme({delay, 1500, 200, container()}, fun(Opts, _) ->
        ?assertMatch({error, {kme_unreachable, _}},
                     epdg_qkd014_client:get_key(?SAE, ?KEY_ID,
                                                Opts#{timeout := 300}))
    end).

%% Clause 5.1: the SAE shall verify the KME's certificate. A KME whose
%% certificate our CA did not sign gets no request and gives no key.
untrusted_kme_certificate_is_rejected_test() ->
    with_kme({200, container()}, fun(Opts, {_Port, Dir}) ->
        ?assertMatch({error, {kme_unreachable, _}},
                     epdg_qkd014_client:get_key(
                       ?SAE, ?KEY_ID,
                       Opts#{cacertfile := filename:join(Dir, "other-ca.crt")}))
    end).

%% The certificate names "localhost"; reached under another name it is
%% not the KME we configured.
kme_host_name_is_checked_test() ->
    with_kme({200, container()}, fun(Opts, {Port, _Dir}) ->
        ?assertMatch({error, {kme_unreachable, _}},
                     epdg_qkd014_client:get_key(
                       ?SAE, ?KEY_ID,
                       Opts#{url := "https://127.0.0.1:" ++
                                    integer_to_list(Port)}))
    end).

kme_down_is_an_error_test() ->
    epdg_metrics:init(),
    {ok, _} = application:ensure_all_started(inets),
    {ok, _} = application:ensure_all_started(ssl),
    ?assertMatch({error, {kme_unreachable, _}},
                 epdg_qkd014_client:get_key(
                   ?SAE, ?KEY_ID,
                   #{url => "https://localhost:1", certfile => "/nonexistent",
                     keyfile => "/nonexistent", cacertfile => "/nonexistent",
                     timeout => 500})).
