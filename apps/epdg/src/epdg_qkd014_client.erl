%%%-------------------------------------------------------------------
%%% @doc ETSI GS QKD 014 V1.1.1 key delivery client (ADR-0070).
%%%
%%% The ePDG is the slave SAE: the UE side (master SAE) got a key and
%%% its key ID from its KME with "Get key" and sent the key ID in
%%% N(PPK_IDENTITY). get_key/2 fetches the same key from our KME with
%%% "Get key with key IDs" (clause 5.4):
%%%
%%%   POST https://<KME>/api/v1/keys/<master SAE ID>/dec_keys
%%%   {"key_IDs": [{"key_ID": "<uuid>"}]}
%%%
%%% The KME removes a key once it has delivered it, so each key ID
%%% works once. HTTPS with mutual TLS is mandatory (clause 5.1): the KME
%%% learns our SAE ID from the client certificate, and we check the
%%% KME's certificate and host name.
%%%
%%% "Get status" is not used: it reports the keys a master SAE can
%%% request for a slave SAE, and the ePDG is never the master.
%%%
%%% The key is never logged.
%%% @end
%%%-------------------------------------------------------------------
-module(epdg_qkd014_client).

-export([get_key/2]).

-ifdef(TEST).
-export([get_key/3, parse_response/3]).
-endif.

-define(NOT_FOUND_MSG, <<"one or more keys specified are not found on KME">>).

-type result() :: {ok, binary()} | not_found | {error, term()}.

-spec get_key(binary(), binary()) -> result().
get_key(MasterSaeId, KeyId) ->
    get_key(MasterSaeId, KeyId,
            #{url => epdg_config:get(qkd_kme_url, ""),
              certfile => epdg_config:get(qkd_tls_cert_file, ""),
              keyfile => epdg_config:get(qkd_tls_key_file, ""),
              cacertfile => epdg_config:get(qkd_tls_ca_file, ""),
              timeout => epdg_config:get(qkd_timeout_ms, 2000)}).

-spec get_key(binary(), binary(), map()) -> result().
get_key(MasterSaeId, KeyId, #{url := Base, timeout := Timeout} = Opts) ->
    epdg_metrics:inc(qkd_key_requests_total),
    Url = Base ++ "/api/v1/keys/" ++
          uri_string:quote(binary_to_list(MasterSaeId)) ++ "/dec_keys",
    Body = jsx:encode(#{<<"key_IDs">> => [#{<<"key_ID">> => KeyId}]}),
    SslOpts = [{verify, verify_peer},
               {cacertfile, maps:get(cacertfile, Opts)},
               {certfile, maps:get(certfile, Opts)},
               {keyfile, maps:get(keyfile, Opts)},
               {versions, ['tlsv1.3', 'tlsv1.2']},
               {customize_hostname_check,
                [{match_fun, public_key:pkix_verify_hostname_match_fun(https)}]}],
    Result =
        try httpc:request(post, {Url, [], "application/json", Body},
                          [{timeout, Timeout}, {connect_timeout, Timeout},
                           {ssl, SslOpts}, {autoredirect, false}],
                          [{body_format, binary}]) of
            {ok, {{_, Status, _}, _Headers, RespBody}} ->
                parse_response(Status, RespBody, KeyId);
            {error, Reason} ->
                {error, {kme_unreachable, Reason}}
        catch
            Class:Reason -> {error, {kme_request, Class, Reason}}
        end,
    case Result of
        {error, Why} ->
            epdg_metrics:inc(qkd_key_errors_total),
            logger:error("QKD 014: dec_keys for master SAE ~s key ~s "
                         "failed: ~p", [MasterSaeId, KeyId, Why]);
        not_found ->
            logger:warning("QKD 014: the KME has no key ~s for master SAE ~s",
                           [KeyId, MasterSaeId]);
        {ok, _} ->
            ok
    end,
    Result.

%% Clause 5.4 table 8 and clause 6.4: 200 with a key container; 400 with
%% the fixed message when the KME does not have the key (unknown or
%% already delivered); 401 when the key was not requested for us; 503
%% on a KME fault. Everything but "found" and "not found" is an error,
%% so that a KME problem is never mistaken for a UE without a PPK.
-spec parse_response(integer(), binary(), binary()) -> result().
parse_response(200, Body, KeyId) ->
    try jsx:decode(Body, [return_maps]) of
        #{<<"keys">> := Keys} when is_list(Keys) ->
            case [K || #{<<"key_ID">> := Id, <<"key">> := K} <- Keys,
                       string:lowercase(Id) =:= string:lowercase(KeyId)] of
                [B64] ->
                    try {ok, base64:decode(B64)}
                    catch _:_ -> {error, kme_bad_key_encoding}
                    end;
                _ ->
                    {error, kme_key_id_mismatch}
            end;
        _ ->
            {error, kme_bad_response}
    catch
        _:_ -> {error, kme_bad_response}
    end;
parse_response(400, Body, _KeyId) ->
    try jsx:decode(Body, [return_maps]) of
        #{<<"message">> := ?NOT_FOUND_MSG} -> not_found;
        #{<<"message">> := Msg} -> {error, {kme_bad_request, Msg}};
        _ -> {error, {kme_bad_request, <<>>}}
    catch
        _:_ -> {error, {kme_bad_request, <<>>}}
    end;
parse_response(401, _Body, _KeyId) ->
    {error, kme_unauthorized};
parse_response(Status, _Body, _KeyId) ->
    {error, {kme_http_status, Status}}.
