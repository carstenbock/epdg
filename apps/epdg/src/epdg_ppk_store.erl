%%%-------------------------------------------------------------------
%%% @doc Post-quantum preshared keys for IKEv2 (RFC 8784, ADR-0070).
%%%
%%% lookup/1 maps the PPK_ID a UE sent in N(PPK_IDENTITY) to the key.
%%% Two sources, one per ePDG (EPDG_IKE_PPK_SOURCE):
%%%
%%%   static  one file per PPK_ID in EPDG_IKE_PPK_DIR (a mounted
%%%           Kubernetes Secret); the file holds the key in base64.
%%%   qkd014  the PPK_ID is "<master SAE ID>:<key ID>"; the key is
%%%           fetched from the KME (ETSI GS QKD 014, "Get key with key
%%%           IDs"). That format is our own convention: neither RFC 8784
%%%           nor ETSI GS QKD 014 say how the key ID reaches the peer.
%%%
%%% Results: {ok, PPK}; not_found (this ePDG has no such PPK, the RFC
%%% 8784 "not configured" case, which may fall back to NO_PPK_AUTH);
%%% {error, Reason} (the PPK exists or may exist but cannot be used:
%%% the caller must fail the exchange, never fall back).
%%%
%%% The PPK_ID comes from the network before the UE is authenticated,
%%% so it is checked strictly before it is used as a file name or in a
%%% URL. Only PPK_ID_FIXED (type 2) is supported.
%%% @end
%%%-------------------------------------------------------------------
-module(epdg_ppk_store).

-export([lookup/1]).

-ifdef(TEST).
-export([lookup_static/2, lookup_qkd/3, parse_qkd_id/1]).
-endif.

-define(PPK_ID_FIXED, 2).
%% RFC 8784 §6: at least 256 bits of entropy.
-define(MIN_PPK_LEN, 32).
-define(MAX_ID_LEN, 128).

-type result() :: {ok, binary()} | not_found | {error, term()}.

-spec lookup(binary()) -> result().
lookup(<<?PPK_ID_FIXED, Id/binary>>) ->
    case epdg_config:get(ike_ppk_source, static) of
        static ->
            lookup_static(Id, epdg_config:get(ike_ppk_dir, ""));
        qkd014 ->
            lookup_qkd(Id, epdg_config:get(qkd_allowed_sae_ids, []),
                       fun epdg_qkd014_client:get_key/2)
    end;
lookup(_OtherTypeOrEmpty) ->
    not_found.

%%====================================================================
%% static: <dir>/<PPK_ID>, base64
%%====================================================================

-spec lookup_static(binary(), string()) -> result().
lookup_static(Id, Dir) ->
    case valid_token(Id) of
        true ->
            case file:read_file(filename:join(Dir, binary_to_list(Id))) of
                {ok, Content} -> decode_static(Id, Content);
                {error, enoent} -> not_found;
                {error, Reason} -> {error, {ppk_file, Reason}}
            end;
        false ->
            not_found
    end.

decode_static(Id, Content) ->
    try base64:decode(string:trim(Content)) of
        PPK -> check_length(Id, PPK)
    catch
        _:_ ->
            logger:error("PPK ~s: the file is not valid base64", [Id]),
            {error, ppk_not_base64}
    end.

%%====================================================================
%% qkd014: "<master SAE ID>:<key ID>"
%%====================================================================

-spec lookup_qkd(binary(), [binary()],
                 fun((binary(), binary()) -> result())) -> result().
lookup_qkd(Id, AllowedSaeIds, GetKey) ->
    case parse_qkd_id(Id) of
        {ok, SaeId, KeyId} ->
            case lists:member(SaeId, AllowedSaeIds) of
                true ->
                    case GetKey(SaeId, KeyId) of
                        {ok, PPK} -> check_length(Id, PPK);
                        Other -> Other
                    end;
                false ->
                    logger:warning("PPK: master SAE ~s is not in "
                                   "EPDG_QKD_ALLOWED_SAE_IDS", [SaeId]),
                    not_found
            end;
        error ->
            not_found
    end.

%% The key ID is a UUID (ETSI GS QKD 014 clause 6.3), so the last ":"
%% separates it from the SAE ID.
-spec parse_qkd_id(binary()) -> {ok, binary(), binary()} | error.
parse_qkd_id(Id) when byte_size(Id) > 37, byte_size(Id) =< ?MAX_ID_LEN + 37 ->
    SaeLen = byte_size(Id) - 37,
    case Id of
        <<SaeId:SaeLen/binary, $:, KeyId:36/binary>> ->
            case valid_token(SaeId) andalso is_uuid(KeyId) of
                true -> {ok, SaeId, KeyId};
                false -> error
            end;
        _ ->
            error
    end;
parse_qkd_id(_) ->
    error.

is_uuid(<<A:8/binary, $-, B:4/binary, $-, C:4/binary, $-, D:4/binary, $-,
          E:12/binary>>) ->
    lists:all(fun is_hex/1,
              binary_to_list(<<A/binary, B/binary, C/binary, D/binary,
                               E/binary>>));
is_uuid(_) ->
    false.

is_hex(C) ->
    (C >= $0 andalso C =< $9) orelse (C >= $a andalso C =< $f)
        orelse (C >= $A andalso C =< $F).

%%====================================================================
%% Shared checks
%%====================================================================

%% A name that is safe as a file name and in a URL path: letters,
%% digits, ".", "_" and "-", and neither "." nor "..".
valid_token(<<".">>) -> false;
valid_token(<<"..">>) -> false;
valid_token(Id) when byte_size(Id) >= 1, byte_size(Id) =< ?MAX_ID_LEN ->
    lists:all(fun(C) ->
                      (C >= $a andalso C =< $z) orelse
                      (C >= $A andalso C =< $Z) orelse
                      (C >= $0 andalso C =< $9) orelse
                      C =:= $. orelse C =:= $_ orelse C =:= $-
              end, binary_to_list(Id));
valid_token(_) ->
    false.

check_length(_Id, PPK) when byte_size(PPK) >= ?MIN_PPK_LEN ->
    {ok, PPK};
check_length(Id, PPK) ->
    logger:error("PPK ~s has ~B bits; RFC 8784 section 6 asks for at "
                 "least 256", [Id, bit_size(PPK)]),
    {error, ppk_too_short}.
