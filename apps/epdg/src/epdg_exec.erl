%%%-------------------------------------------------------------------
%%% @doc Runs an external program without a shell.
%%%
%%% `os:cmd/1' executes `/bin/sh -c', which the distroless image does not
%%% contain (ADR-0050). The programs the ePDG still calls (`ip', `nft',
%%% `ethtool') are started directly with `spawn_executable', so there are no
%%% pipes, redirections or quoting: stderr is merged into the output and any
%%% filtering is done by the caller in Erlang.
%%%
%%% The output is collected as one binary (one byte per character, where
%%% `os:cmd/1' returned a list of 16 bytes per character).
%%% @end
%%%-------------------------------------------------------------------
-module(epdg_exec).

-export([run/2, cmd/1]).

%% Exit status of the shell convention for "command not found"; also used
%% when the program could not be started at all.
-define(NOT_STARTED, 127).

%% Run Exe (looked up on PATH) with the argument list Args and wait for it.
%% The port lives in a process of its own, so the caller's mailbox is not
%% searched for port messages and a caller that traps exits sees no 'EXIT'
%% from the port.
-spec run(string(), [string()]) -> {ExitStatus :: non_neg_integer(), Output :: binary()}.
run(Exe, Args) ->
    {Pid, Ref} = spawn_monitor(fun() -> exit({result, do_run(Exe, Args)}) end),
    receive
        {'DOWN', Ref, process, Pid, {result, Result}} ->
            Result;
        {'DOWN', Ref, process, Pid, Reason} ->
            {?NOT_STARTED, iolist_to_binary(io_lib:format("~s: ~p", [Exe, Reason]))}
    end.

%% Run a command given as one string, split at blanks into the program and
%% its arguments. For commands whose words contain no blanks themselves (the
%% `ip' commands built with io_lib:format/2); use run/2 for anything else.
-spec cmd(iodata()) -> {non_neg_integer(), binary()}.
cmd(Cmd) ->
    case string:lexemes(unicode:characters_to_list(Cmd), " ") of
        [Exe | Args] -> run(Exe, Args);
        []           -> {?NOT_STARTED, <<"empty command">>}
    end.

do_run(Exe, Args) ->
    case os:find_executable(Exe) of
        false ->
            {?NOT_STARTED, iolist_to_binary([Exe, ": not found"])};
        Path ->
            Port = erlang:open_port({spawn_executable, Path},
                                    [{args, Args}, exit_status, stderr_to_stdout,
                                     binary, in, hide]),
            collect(Port, [])
    end.

collect(Port, Acc) ->
    receive
        {Port, {data, Data}} ->
            collect(Port, [Data | Acc]);
        {Port, {exit_status, Status}} ->
            {Status, iolist_to_binary(lists:reverse(Acc))}
    end.
