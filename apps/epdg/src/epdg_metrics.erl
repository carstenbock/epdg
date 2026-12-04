%%%-------------------------------------------------------------------
%%% @doc Prometheus-style metrics for ePDG.
%%% Counters and gauges stored in ETS, exposed via HTTP /metrics.
%%% @end
%%%-------------------------------------------------------------------
-module(epdg_metrics).

-export([init/0, inc/1, inc/2,
         gauge_inc/1, gauge_dec/1, gauge_set/2,
         observe_latency/2,
         get/1, format_prometheus/0]).

-define(TAB, epdg_metrics_tab).

init() ->
    case ets:info(?TAB) of
        undefined ->
            ets:new(?TAB, [named_table, public, set, {write_concurrency, true}]);
        _ ->
            ok
    end,
    %% Pre-create counters
    lists:foreach(fun(K) -> ets:insert_new(?TAB, {K, 0}) end, [
        ikev2_packets_received_total,
        ue_sessions_total,
        ue_sessions_active,
        ike_tunnels_established_total,
        ike_auth_success_total,
        ike_auth_failure_total,
        ike_auth_duration_ms_sum,
        ike_auth_duration_ms_count,
        gtpc_requests_total,
        gtpc_responses_total,
        gtpc_timeouts_total,
        gtpc_latency_ms_sum,
        gtpc_latency_ms_count,
        diameter_swm_requests_total,
        diameter_swm_latency_ms_sum,
        diameter_swm_latency_ms_count,
        diameter_swm_peers,
        diameter_swm_transports_reaped_total,
        xfrm_sa_created_total,
        xfrm_sa_deleted_total,
        xfrm_sa_errors_total,
        xfrm_sa_active,
        xfrm_source_check_elements,
        xfrm_source_check_drops_total,
        nft_errors_total,
        gtpc_echo_sent_total,
        gtpc_echo_timeouts_total,
        gtpc_dns_resolves_total,
        gtpc_dns_resolve_errors_total,
        gtpc_peer_down_total,
        gtpc_peer_restarts_total,
        gtpc_create_bearer_req_total,
        gtpc_update_bearer_req_total,
        gtpc_delete_bearer_req_total,
        gtpc_bearer_resp_total,
        gtpc_bearer_no_context_total,
        gtpu_tx_bytes,
        gtpu_rx_bytes,
        gtpu_tx_pkts,
        gtpu_rx_pkts,
        gtpu_peer_down_total,
        gtpu_dedicated_bearers_active,
        gtpu_uplink_dedicated_pkts_total,
        gtpu_uplink_unknown_src_total,
        gtpu_echo_req_rx_total,
        gtpu_echo_rsp_tx_total,
        gtpu_echo_rsp_rx_total,
        gtpu_rx_undecodable_total,
        ue_ip_outside_pool_total,
        ue_inner_ip_key_collision_total,
        dpd_timeout_total,
        dpd_probes_sent_total,
        mobike_update_total,
        mobike_rr_check_total,
        mobike_rr_fail_total,
        ike_redirects_sent_total,
        ike_ppk_used_total,
        ike_ppk_fallback_total,
        ike_ppk_failure_total,
        qkd_key_requests_total,
        qkd_key_errors_total,
        ike_rekey_total,
        child_sa_rekey_total,
        create_child_sa_rejected_total,
        ike_invalid_spi_sent_total,
        ike_messages_fragmented_total,
        ike_fragments_received_total,
        ike_fragments_dropped_total,
        ike_messages_reassembled_total,
        session_superseded_total,
        ike_auth_apn_rejected_total,
        tun_startup_cleaned_total,
        xfrm_reconcile_runs_total,
        xfrm_reconcile_orphan_sas_deleted_total,
        xfrm_reconcile_orphan_policies_deleted_total,
        session_store_writes_total,
        session_store_errors_total,
        sessions_restored_total,
        session_restore_failures_total,
        ike_trace_messages_total,
        ike_trace_dropped_total,
        ike_trace_subscribers
    ]),
    ok.

-spec inc(atom()) -> ok.
inc(Key) -> inc(Key, 1).

-spec inc(atom(), integer()) -> ok.
inc(Key, N) ->
    try ets:update_counter(?TAB, Key, N)
    catch error:badarg -> ets:insert(?TAB, {Key, N})
    end,
    ok.

-spec gauge_inc(atom()) -> ok.
gauge_inc(Key) -> inc(Key, 1).

-spec gauge_dec(atom()) -> ok.
gauge_dec(Key) ->
    try ets:update_counter(?TAB, Key, -1)
    catch error:badarg -> ok
    end,
    ok.

-spec gauge_set(atom(), integer()) -> ok.
gauge_set(Key, Val) ->
    ets:insert(?TAB, {Key, Val}),
    ok.

-spec get(atom()) -> integer().
get(Key) ->
    case ets:lookup(?TAB, Key) of
        [{_, V}] -> V;
        [] -> 0
    end.

-spec observe_latency(atom(), non_neg_integer()) -> ok.
observe_latency(Prefix, DurationMs) ->
    inc(list_to_atom(atom_to_list(Prefix) ++ "_ms_sum"), DurationMs),
    inc(list_to_atom(atom_to_list(Prefix) ++ "_ms_count")),
    ok.

-spec format_prometheus() -> iolist().
format_prometheus() ->
    Entries = ets:tab2list(?TAB),
    [format_entry(E) || E <- lists:sort(Entries)].

format_entry({Key, Value}) ->
    io_lib:format("epdg_~s ~B\n", [Key, Value]).
