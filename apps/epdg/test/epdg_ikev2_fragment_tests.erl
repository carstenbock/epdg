%%%-------------------------------------------------------------------
%%% @doc IKEv2 message fragmentation (RFC 7383).
%%%
%%% Why it matters: a certificate chain makes IKE_AUTH message 4 several
%%% kilobytes long. Sent as one datagram it leaves as IP fragments, which
%%% many NATs and firewalls drop, and the tunnel then never comes up
%%% (KI-410). With IKE fragmentation every datagram stays below the MTU.
%%% These tests pin the wire format of a fragment, the size limit, and the
%%% reassembly rules that keep a hostile or retransmitting peer from
%%% corrupting a request.
%%% @end
%%%-------------------------------------------------------------------
-module(epdg_ikev2_fragment_tests).

-include_lib("eunit/include/eunit.hrl").

-define(IKE_HDR_LEN, 28).
-define(PL_SKF, 53).
-define(PL_IDR, 36).

%%====================================================================
%% Helpers
%%====================================================================

suite_params(EncrId, KeyLen, IntegId) ->
    Suite = #{encr => #{id => EncrId, attrs => #{key_length => KeyLen}},
              prf => #{id => 5},
              integ => case IntegId of
                           none -> none;
                           I -> #{id => I}
                       end},
    {ok, Params} = epdg_ikev2_codec:keys_params_for_suite(Suite),
    Params.

gcm() -> suite_params(20, 256, none).
cbc() -> suite_params(12, 256, 12).   %% AES-CBC-256 + HMAC-SHA2-256-128

derive_keys(Params) ->
    epdg_ikev2_crypto:derive_ike_keys(
      crypto:strong_rand_bytes(256), crypto:strong_rand_bytes(32),
      crypto:strong_rand_bytes(32),
      Params#{spi_i => <<16#1111:64>>, spi_r => <<16#2222:64>>}).

header() ->
    #{initiator_spi => 16#1111, responder_spi => 16#2222,
      exchange_type_raw => 35, flags => 16#20, message_id => 1}.

%% An inner chain the size of IKE_AUTH message 4 with a Let's Encrypt
%% chain: IDr, four certificates, AUTH and an EAP request.
big_chain() ->
    [{idr, crypto:strong_rand_bytes(51)}]
        ++ [{cert, crypto:strong_rand_bytes(N)} || N <- [933, 656, 682, 1140]]
        ++ [{auth, crypto:strong_rand_bytes(80)},
            {eap, crypto:strong_rand_bytes(96)}].

fragments(Params, Keys, MaxLen) ->
    {First, Inner} = epdg_ikev2_codec:encode_payloads(big_chain()),
    {ok, Frags} = epdg_ikev2_crypto:encode_fragments(
                    Params, Keys, responder, header(), First, Inner, MaxLen),
    {First, Inner, Frags}.

decode(Params, Keys, Frag) ->
    epdg_ikev2_crypto:decode_fragment(Params, Keys, responder, Frag).

%%====================================================================
%% Encoding
%%====================================================================

%% The point of the feature: no datagram above the limit, whatever the
%% cipher, and the pieces give the original payload chain back.
no_fragment_exceeds_the_limit_and_the_message_survives_test_() ->
    [fun() ->
             Keys = derive_keys(Params),
             {First, Inner, Frags} = fragments(Params, Keys, MaxLen),
             ?assert(length(Frags) > 1),
             [?assert(byte_size(F) =< MaxLen) || F <- Frags],
             Decoded = [begin {ok, D} = decode(Params, Keys, F), D end
                        || F <- Frags],
             ?assertEqual(Inner,
                          iolist_to_binary([maps:get(data, D) || D <- Decoded])),
             ?assertEqual(lists:seq(1, length(Frags)),
                          [maps:get(frag_num, D) || D <- Decoded]),
             [?assertEqual(length(Frags), maps:get(total, D)) || D <- Decoded],
             %% RFC 7383 section 2.5: only fragment 1 names the first inner
             %% payload, the others carry 0.
             ?assertEqual([First | lists:duplicate(length(Frags) - 1, 0)],
                          [maps:get(next_payload, D) || D <- Decoded])
     end || Params <- [gcm(), cbc()], MaxLen <- [1248, 576 - 32, 1228]].

%% What a peer's parser sees: an ordinary IKE header that names the
%% Encrypted Fragment payload, with the length of this datagram and the
%% message id of the whole message.
fragment_wire_format_test() ->
    Params = gcm(),
    Keys = derive_keys(Params),
    {_First, _Inner, Frags} = fragments(Params, Keys, 1248),
    Total = length(Frags),
    lists:foreach(
      fun({N, F}) ->
              Len = byte_size(F),
              PlLen = Len - ?IKE_HDR_LEN,
              ?assertMatch(<<16#1111:64, 16#2222:64, ?PL_SKF:8, 2:4, 0:4, 35:8,
                             16#20:8, 1:32, Len:32,
                             _NextPl:8, 0:8, PlLen:16, N:16, Total:16,
                             _/binary>>, F)
      end, lists:zip(lists:seq(1, Total), Frags)),
    <<_:?IKE_HDR_LEN/binary, FirstNext:8, _/binary>> = hd(Frags),
    ?assertEqual(?PL_IDR, FirstNext).

%% Every fragment has its own IV: equal plaintext blocks must not show.
fragments_use_fresh_ivs_test() ->
    Params = gcm(),
    Keys = derive_keys(Params),
    {_, _, Frags} = fragments(Params, Keys, 1248),
    IVs = [IV || <<_:?IKE_HDR_LEN/binary, _:8/binary, IV:8/binary, _/binary>>
                     <- Frags],
    ?assertEqual(length(Frags), length(lists:usort(IVs))).

too_small_a_limit_is_refused_test() ->
    Params = gcm(),
    Keys = derive_keys(Params),
    {First, Inner} = epdg_ikev2_codec:encode_payloads(big_chain()),
    ?assertEqual({error, fragment_size_too_small},
                 epdg_ikev2_crypto:encode_fragments(
                   Params, Keys, responder, header(), First, Inner, 100)).

%% The refactoring left the unfragmented encoding as it was: one SK
%% payload that decode_encrypted_message/4 reads.
unfragmented_message_still_decodes_test_() ->
    [fun() ->
             Keys = derive_keys(Params),
             {First, Inner} = epdg_ikev2_codec:encode_payloads(big_chain()),
             {ok, Msg} = epdg_ikev2_crypto:encode_encrypted_inner(
                           Params, Keys, initiator, header(), First, Inner),
             {ok, #{first_inner := First, plaintext := Inner}} =
                 epdg_ikev2_crypto:decode_encrypted_message(
                   Params, Keys, initiator, Msg)
     end || Params <- [gcm(), cbc()]].

%%====================================================================
%% Decoding: nothing unauthenticated is accepted
%%====================================================================

tampered_fragment_is_rejected_test_() ->
    [fun() ->
             Keys = derive_keys(Params),
             {_, _, [F | _]} = fragments(Params, Keys, 1248),
             %% Fragment Number, Total Fragments and the ciphertext are all
             %% covered by the ICV.
             [begin
                  <<Before:Pos/binary, B:8, Rest/binary>> = F,
                  Bad = <<Before/binary, (B bxor 1):8, Rest/binary>>,
                  ?assertMatch({error, _}, decode(Params, Keys, Bad))
              end || Pos <- [?IKE_HDR_LEN + 5, ?IKE_HDR_LEN + 7,
                             ?IKE_HDR_LEN + 40, byte_size(F) - 1]]
     end || Params <- [gcm(), cbc()]].

fragment_under_other_keys_is_rejected_test() ->
    Params = gcm(),
    {_, _, [F | _]} = fragments(Params, derive_keys(Params), 1248),
    ?assertEqual({error, icv_check_failed},
                 decode(Params, derive_keys(Params), F)).

truncated_and_malformed_fragments_are_rejected_test() ->
    Params = gcm(),
    Keys = derive_keys(Params),
    {_, _, [F | _]} = fragments(Params, Keys, 1248),
    ?assertMatch({error, _}, decode(Params, Keys, binary:part(F, 0, 60))),
    %% Fragment Number 0 and a number above the total do not exist.
    <<H:?IKE_HDR_LEN/binary, P:4/binary, _N:16, T:16, R/binary>> = F,
    ?assertEqual({error, fragment_malformed},
                 decode(Params, Keys, <<H/binary, P/binary, 0:16, T:16, R/binary>>)),
    ?assertEqual({error, fragment_malformed},
                 decode(Params, Keys,
                        <<H/binary, P/binary, (T + 1):16, T:16, R/binary>>)).

%%====================================================================
%% Reassembly (RFC 7383 section 2.6)
%%====================================================================

add(Rx, MsgId, N, Total, Chunk) ->
    epdg_ue_fsm:fragment_add(Rx, MsgId, 35, N, Total, 35 + N, Chunk).

fragments_in_any_order_give_the_message_test() ->
    {more, R1} = add(undefined, 1, 3, 3, <<"cc">>),
    {more, R2} = add(R1, 1, 1, 3, <<"aa">>),
    %% first_inner comes from fragment 1 whenever it arrives.
    ?assertEqual({complete, 36, <<"aabbcc">>}, add(R2, 1, 2, 3, <<"bb">>)).

duplicate_fragment_does_not_replace_the_first_copy_test() ->
    {more, R1} = add(undefined, 1, 1, 2, <<"aa">>),
    {more, R1} = add(R1, 1, 1, 2, <<"XX">>),
    ?assertEqual({complete, 36, <<"aabb">>}, add(R1, 1, 2, 2, <<"bb">>)).

%% The sender tried again with smaller fragments: the old pieces must not
%% be mixed with the new ones.
larger_total_restarts_and_smaller_total_is_ignored_test() ->
    {more, R1} = add(undefined, 1, 1, 2, <<"old">>),
    {more, R2} = add(R1, 1, 2, 3, <<"b">>),
    ?assertEqual(ignore, add(R2, 1, 2, 2, <<"old2">>)),
    {more, R3} = add(R2, 1, 1, 3, <<"a">>),
    ?assertEqual({complete, 36, <<"abc">>}, add(R3, 1, 3, 3, <<"c">>)).

newer_request_replaces_an_unfinished_one_and_older_is_ignored_test() ->
    {more, R1} = add(undefined, 5, 1, 2, <<"five">>),
    ?assertEqual(ignore, add(R1, 4, 1, 2, <<"four">>)),
    {more, R2} = add(R1, 6, 2, 2, <<"y">>),
    ?assertEqual({complete, 36, <<"xy">>}, add(R2, 6, 1, 2, <<"x">>)).

%% An authenticated peer still must not make the ePDG hold unbounded data.
reassembly_is_bounded_test() ->
    ?assertEqual(ignore, add(undefined, 1, 1, 65, <<"a">>)),
    Big = binary:copy(<<0>>, 40000),
    {more, R1} = add(undefined, 1, 1, 3, Big),
    ?assertEqual(ignore, add(R1, 1, 2, 3, Big)).
