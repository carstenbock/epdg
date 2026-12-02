%%%-------------------------------------------------------------------
%%% @doc Test helper: a KME that answers every request with what the
%%% test configured, over TLS with a required client certificate. It is
%%% not a KME simulator (apps/qkd-kme-sim is); it only gives
%%% epdg_qkd014_client a real HTTPS peer.
%%% @end
%%%-------------------------------------------------------------------
-module(qkd_kme_stub).

-export([start/1, stop/0, client_opts/1, last_request/0, init/2]).

-include_lib("public_key/include/public_key.hrl").

-define(LISTENER, qkd_kme_stub).

%% Reply :: {Status, Body} | {delay, Ms, Status, Body}
%% Returns the port and the directory with the client's PEM files.
start(Reply) ->
    {ok, _} = application:ensure_all_started(cowboy),
    {ok, _} = application:ensure_all_started(inets),
    San = #'Extension'{extnID = ?'id-ce-subjectAltName', critical = false,
                       extnValue = [{dNSName, "localhost"}]},
    %% P-256 and SHA-256: TLS 1.3 accepts neither the default curve nor
    %% the default SHA-1 signatures of pkix_test_data/1.
    Key = {key, {namedCurve, secp256r1}},
    Digest = {digest, sha256},
    #{server_config := Server, client_config := Client} =
        public_key:pkix_test_data(
          #{server_chain => #{root => [Key, Digest], intermediates => [],
                              peer => [Key, Digest, {extensions, [San]}]},
            client_chain => #{root => [Key, Digest], intermediates => [],
                              peer => [Key, Digest]}}),
    Dir = filename:join("/tmp", "qkd_kme_stub_" ++
                        integer_to_list(erlang:unique_integer([positive]))),
    ok = filelib:ensure_dir(filename:join(Dir, "x")),
    write_pem(Dir, "tls.crt", [{'Certificate', proplists:get_value(cert, Client)}]),
    write_pem(Dir, "tls.key", [proplists:get_value(key, Client)]),
    write_pem(Dir, "ca.crt", [{'Certificate', C}
                              || C <- proplists:get_value(cacerts, Client)]),
    %% A CA that did not sign the stub's certificate.
    #{server_config := Other} =
        public_key:pkix_test_data(
          #{server_chain => #{root => [Key, Digest], intermediates => [], peer => [Key, Digest]},
            client_chain => #{root => [Key, Digest], intermediates => [], peer => [Key, Digest]}}),
    write_pem(Dir, "other-ca.crt", [{'Certificate', C}
                                    || C <- proplists:get_value(cacerts, Other)]),
    persistent_term:put({?MODULE, reply}, Reply),
    Dispatch = cowboy_router:compile([{'_', [{'_', ?MODULE, []}]}]),
    {ok, _} = cowboy:start_tls(
                ?LISTENER,
                [{port, 0}, {verify, verify_peer}, {fail_if_no_peer_cert, true}
                 | Server],
                #{env => #{dispatch => Dispatch}}),
    {ranch:get_port(?LISTENER), Dir}.

stop() ->
    cowboy:stop_listener(?LISTENER).

client_opts({Port, Dir}) ->
    #{url => "https://localhost:" ++ integer_to_list(Port),
      certfile => filename:join(Dir, "tls.crt"),
      keyfile => filename:join(Dir, "tls.key"),
      cacertfile => filename:join(Dir, "ca.crt"),
      timeout => 2000}.

last_request() ->
    persistent_term:get({?MODULE, last_request}, undefined).

init(Req0, State) ->
    {ok, Body, Req1} = cowboy_req:read_body(Req0),
    persistent_term:put({?MODULE, last_request},
                        #{method => cowboy_req:method(Req1),
                          path => cowboy_req:path(Req1),
                          body => Body}),
    {Status, RespBody} =
        case persistent_term:get({?MODULE, reply}) of
            {delay, Ms, S, B} -> timer:sleep(Ms), {S, B};
            {S, B} -> {S, B}
        end,
    Req = cowboy_req:reply(Status,
                           #{<<"content-type">> => <<"application/json">>},
                           RespBody, Req1),
    {ok, Req, State}.

write_pem(Dir, Name, Entries) ->
    Pem = public_key:pem_encode([{Type, Der, not_encrypted}
                                 || {Type, Der} <- Entries]),
    ok = file:write_file(filename:join(Dir, Name), Pem).
