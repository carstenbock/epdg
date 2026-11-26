-module(epdg_li_feed_tests).
-include_lib("eunit/include/eunit.hrl").

info() ->
    #{state => established, imsi => <<"262240000099105">>, nai => null, apn => <<"ims">>,
      peer_ip => <<"198.51.100.7">>, peer_port => 4500, ue_inner_ip => <<"10.46.0.9">>,
      ue_inner_ipv6 => <<"fd00:0:0:1::9">>, mobike => true,
      responder_spi => <<"00000000deadbeef">>, initiator_spi => <<"0000000000000001">>,
      swm_session_id => null}.

%% The sidecar reports where a subscriber's tunnel comes from: the outer
%% address and port must reach it as the ePDG saw them, with the identity
%% and both inner addresses, under a name that stays the same for the
%% tunnel's life (its responder SPI).
message_test() ->
    {epdg_tunnel, moved, Tunnel} = binary_to_term(epdg_li_feed:message(moved, info(), 1795000000)),
    ?assertMatch(#{id := <<"00000000deadbeef">>, time := 1795000000,
                   imsi := <<"262240000099105">>, ue_ip := {198, 51, 100, 7}, ue_port := 4500,
                   apn := <<"ims">>,
                   inner := [{10, 46, 0, 9}, {16#fd00, 0, 0, 1, 0, 0, 0, 9}]}, Tunnel),
    ?assertNot(maps:is_key(imei, Tunnel)).

%% A session without a subscriber (not authenticated yet) is not a tunnel.
no_subscriber_test() ->
    ?assertEqual(undefined, epdg_li_feed:message(up, (info())#{imsi => null}, 0)).

%% TS 24.302 clause 8.2.9.2. The ePDG asks with an empty value; what a UE
%% answers must come out as the digits of its IMEI, whichever of the two
%% forms it sends, so that a device can be found by them.
device_identity_test() ->
    ?assertEqual(<<1:16, 1>>, epdg_ikev2_codec:encode_device_identity_request(imei)),
    ?assertEqual(request, epdg_ikev2_codec:decode_device_identity(<<1:16, 1>>)),
    %% IMEI 356938035643809: 15 digits, the last half octet filled
    Imei = <<16#53, 16#96, 16#83, 16#30, 16#65, 16#34, 16#08, 16#f9>>,
    ?assertEqual({imei, <<"356938035643809">>},
                 epdg_ikev2_codec:decode_device_identity(<<9:16, 1, Imei/binary>>)),
    ImeiSv = <<16#53, 16#96, 16#83, 16#30, 16#65, 16#34, 16#08, 16#21>>,
    ?assertEqual({imeisv, <<"3569380356438012">>},
                 epdg_ikev2_codec:decode_device_identity(<<9:16, 2, ImeiSv/binary>>)),
    ?assertEqual(error, epdg_ikev2_codec:decode_device_identity(<<1:16, 3, 1, 2>>)),
    ?assertEqual(error, epdg_ikev2_codec:decode_device_identity(<<>>)).

%% A session with a device identity tells it to the sidecar.
message_with_imei_test() ->
    {epdg_tunnel, up, Tunnel} =
        binary_to_term(epdg_li_feed:message(up, (info())#{imei => <<"356938035643809">>}, 1)),
    ?assertEqual(<<"356938035643809">>, maps:get(imei, Tunnel)).
