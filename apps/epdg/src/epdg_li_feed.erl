%%%-------------------------------------------------------------------
%%% @doc Tunnel events for the forwarder of this pod (lawful interception,
%%% ADR-0054).
%%%
%%% The ePDG tells the li-x2x3-forwarder sidecar about every tunnel: set
%%% up, moved to another outer address (MOBIKE), gone. It knows no task and
%%% no target and does the same for every subscriber; the sidecar decides
%%% which tunnels are reported and writes the records.
%%%
%%% On the Unix socket `EPDG_LI_SOCKET' (empty: nothing is sent), messages
%%% with a length of four octets, each `{epdg_tunnel, Kind, Tunnel}' in
%%% the external term format:
%%%
%%%   up | moved | down   as they happen
%%%   active              a tunnel that is up, told some time after the
%%%                       socket connected (the sidecar or this ePDG may
%%%                       have restarted)
%%%   sync                every tunnel that is up has been told
%%%
%%% Events while the socket is not connected are dropped; the `active'
%%% round after the next connect brings the sidecar up to date, without
%%% the records of what happened in between.
%%%
%%% Nothing here is logged with a subscriber's identity.
%%% @end
%%%-------------------------------------------------------------------
-module(epdg_li_feed).
-behaviour(gen_server).

-export([start_link/0, tunnel/2, message/3]).
-export([init/1, handle_call/3, handle_cast/2, handle_info/2]).

-define(RETRY, 2000).
%% After a restart the ePDG restores its sessions first (epdg_session_restore).
-define(SYNC_AFTER, 60000).

start_link() ->
    gen_server:start_link({local, ?MODULE}, ?MODULE, [], []).

%% Called by a UE FSM with its session_info/2 map.
-spec tunnel(up | moved | down, map()) -> ok.
tunnel(Kind, Info) ->
    gen_server:cast(?MODULE, {tunnel, Kind, Info, erlang:system_time(second)}).

init([]) ->
    case epdg_config:get(li_socket, "") of
        "" ->
            {ok, off};
        Path ->
            self() ! connect,
            {ok, #{path => Path, socket => undefined}}
    end.

handle_call(_, _From, State) -> {reply, ok, State}.

handle_cast({tunnel, Kind, Info, Time}, #{socket := Socket} = State) when Socket =/= undefined ->
    send(Socket, message(Kind, Info, Time)),
    {noreply, State};
handle_cast(_, State) ->
    {noreply, State}.

handle_info(connect, #{path := Path, socket := undefined} = State) ->
    case gen_tcp:connect({local, Path}, 0, [binary, {packet, 4}, {active, true}], 1000) of
        {ok, Socket} ->
            erlang:send_after(?SYNC_AFTER, self(), {sync, Socket}),
            {noreply, State#{socket := Socket}};
        {error, _} ->
            erlang:send_after(?RETRY, self(), connect),
            {noreply, State}
    end;
handle_info({sync, Socket}, #{socket := Socket} = State) ->
    Time = erlang:system_time(second),
    [case catch epdg_ue_fsm:get_info(Pid) of
         {ok, #{state := established} = Info} -> send(Socket, message(active, Info, Time));
         _ -> ok
     end || Entry <- epdg_ue_registry:all(), Pid <- [element(2, Entry)], is_pid(Pid)],
    send(Socket, term_to_binary({epdg_tunnel, sync, #{time => Time}})),
    {noreply, State};
handle_info({tcp_closed, Socket}, #{socket := Socket} = State) ->
    erlang:send_after(?RETRY, self(), connect),
    {noreply, State#{socket := undefined}};
handle_info({tcp_error, Socket, _}, #{socket := Socket} = State) ->
    gen_tcp:close(Socket),
    erlang:send_after(?RETRY, self(), connect),
    {noreply, State#{socket := undefined}};
handle_info(_, State) ->
    {noreply, State}.

send(Socket, undefined) when is_port(Socket) -> ok;
send(Socket, Bin) -> _ = gen_tcp:send(Socket, Bin), ok.

%% The message for a session, or undefined for one that has no subscriber
%% yet. Pure, for tests.
-spec message(atom(), map(), non_neg_integer()) -> binary() | undefined.
message(Kind, #{imsi := Imsi, responder_spi := Spi, peer_ip := PeerIp} = Info, Time)
  when is_binary(Imsi), is_binary(Spi), is_binary(PeerIp) ->
    {ok, UeIp} = inet:parse_address(binary_to_list(PeerIp)),
    Inner = [A || Key <- [ue_inner_ip, ue_inner_ipv6],
                  {ok, A} <- [parse(maps:get(Key, Info, null))]],
    Optional = [{apn, Apn} || #{apn := Apn} <- [Info], is_binary(Apn)]
        ++ [{imei, Imei} || #{imei := Imei} <- [Info], is_binary(Imei)]
        ++ [{inner, Inner} || Inner =/= []],
    %% tunnel_id: the SPI the tunnel came up with; responder_spi changes
    %% when the UE rekeys the IKE SA.
    Tunnel = maps:merge(#{id => maps:get(tunnel_id, Info, Spi), time => Time, imsi => Imsi, ue_ip => UeIp,
                          ue_port => case maps:get(peer_port, Info, null) of
                                         P when is_integer(P) -> P;
                                         _ -> 0
                                     end,
                          epdg_ip => epdg_ip(),
                          operator => operator()},
                        maps:from_list(Optional)),
    term_to_binary({epdg_tunnel, Kind, Tunnel});
message(_, _, _) ->
    undefined.

parse(B) when is_binary(B) -> inet:parse_address(binary_to_list(B));
parse(_) -> error.

%% The address the UEs reach this ePDG on (EPDG_LI_EPDG_IP; default: the
%% IKE bind address).
epdg_ip() ->
    Configured = case epdg_config:get(li_epdg_ip, "") of
                     "" -> epdg_config:get(ike_bind_addr, "0.0.0.0");
                     A -> A
                 end,
    case inet:parse_address(Configured) of
        {ok, Ip} -> Ip;
        _ -> {0, 0, 0, 0}
    end.

operator() ->
    iolist_to_binary([epdg_config:get(mcc, "001"), epdg_config:get(mnc, "01")]).
