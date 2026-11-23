-module(epdg_exec_tests).
-include_lib("eunit/include/eunit.hrl").

%% epdg_exec exists because the distroless image has no /bin/sh (ADR-0050).
%% These tests pin the properties the callers rely on, each of which differs
%% from os:cmd/1.

%% WHY: no shell may be involved. A shell would treat `|' and `;' as syntax;
%% started directly, the program receives them as plain arguments.
metacharacters_are_plain_arguments_test() ->
    ?assertEqual({0, <<"a|b ; c $HOME\n">>},
                 epdg_exec:cmd("echo a|b ; c $HOME")).

%% WHY: the callers build `ip' commands with io_lib:format/2, which returns
%% deep lists; they must not have to flatten them first.
cmd_accepts_iodata_test() ->
    ?assertEqual({0, <<"x 7\n">>},
                 epdg_exec:cmd(io_lib:format("echo ~s ~B", ["x", 7]))).

%% WHY: `ip' reports a failure on stderr and by its exit status. Both must
%% reach the caller, or a failed SA or rule installation looks like success.
failure_reports_status_and_stderr_test() ->
    {Status, Out} = epdg_exec:run("ls", ["/epdg-exec-tests-no-such-path"]),
    ?assertNotEqual(0, Status),
    ?assertNotEqual(<<>>, Out).

%% WHY: an image that lacks a program must produce an error the caller logs,
%% not a crash of the forwarder or the XFRM server.
missing_program_is_an_error_result_test() ->
    {Status, Out} = epdg_exec:run("epdg-exec-tests-no-such-program", []),
    ?assertEqual(127, Status),
    ?assertNotEqual(<<>>, Out).

%% WHY: the GTP-U forwarder and epdg_srccheck trap exits and own ports of
%% their own. A command must leave nothing behind in the caller's mailbox.
caller_mailbox_stays_clean_test() ->
    Old = process_flag(trap_exit, true),
    try
        {0, _} = epdg_exec:run("echo", ["x"]),
        ?assertEqual(none, receive M -> M after 100 -> none end)
    after
        process_flag(trap_exit, Old)
    end.
