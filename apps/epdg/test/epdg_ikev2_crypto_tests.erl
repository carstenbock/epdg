%%%-------------------------------------------------------------------
%%% @doc EUnit tests for epdg_ikev2_crypto: SK-protected message
%%% encode/decode round-trips across the widened TS 33.402 cipher set,
%%% ICV truncation lengths, and tamper detection (a flipped ciphertext
%%% byte must fail the integrity check, never decrypt silently).
%%% @end
%%%-------------------------------------------------------------------
-module(epdg_ikev2_crypto_tests).

-include_lib("eunit/include/eunit.hrl").

-define(IKE_HDR_LEN, 28).
-define(SK_HDR_LEN, 4).

%% A fixed inner payload chain: one NONCE payload (4-byte generic
%% header + 16 bytes) = 20 bytes of inner plaintext.
-define(INNER_NONCE, <<"0123456789abcdef">>).
-define(INNER_LEN, 20).

%%====================================================================
%% Helpers
%%====================================================================

suite_params(EncrId, KeyLen, PrfId, IntegId) ->
    Suite = #{encr => #{id => EncrId, attrs => #{key_length => KeyLen}},
              prf => #{id => PrfId},
              integ => case IntegId of
                           none -> none;
                           I -> #{id => I}
                       end},
    {ok, Params} = epdg_ikev2_codec:keys_params_for_suite(Suite),
    Params.

derive_keys(Params) ->
    SharedSecret = crypto:strong_rand_bytes(256),
    NonceI = crypto:strong_rand_bytes(32),
    NonceR = crypto:strong_rand_bytes(32),
    epdg_ikev2_crypto:derive_ike_keys(
        SharedSecret, NonceI, NonceR,
        Params#{spi_i => <<16#1111:64>>, spi_r => <<16#2222:64>>}).

header() ->
    #{initiator_spi => 16#1111, responder_spi => 16#2222,
      exchange_type_raw => 37, flags => 16#20, message_id => 1}.

encode(Params, Keys) ->
    {ok, Msg} = epdg_ikev2_crypto:encode_encrypted_message(
        Params, Keys, responder, header(), [{nonce, ?INNER_NONCE}]),
    Msg.

decode(Params, Keys, Msg) ->
    epdg_ikev2_crypto:decode_encrypted_message(Params, Keys, responder, Msg).

roundtrip(Params) ->
    Keys = derive_keys(Params),
    Msg = encode(Params, Keys),
    {ok, #{payloads := Payloads}} = decode(Params, Keys, Msg),
    ?assertMatch([#{type := nonce, data := ?INNER_NONCE}], Payloads),
    {Msg, Keys}.

%% Actual ICV length on the wire, reconstructed from the message size:
%% total = IKE hdr + SK hdr + IV + ciphertext + ICV.
icv_len_of(Msg, IvLen, CtLen) ->
    byte_size(Msg) - ?IKE_HDR_LEN - ?SK_HDR_LEN - IvLen - CtLen.

%% Ciphertext length for the CBC path: inner | padding | pad-len byte,
%% padded to the AES block size (mirrors encode_encrypted_message/5).
cbc_ct_len(InnerLen) ->
    PadBytes = (16 - ((InnerLen + 1) rem 16)) rem 16,
    InnerLen + 1 + PadBytes.

flip_byte(Bin, Pos) ->
    <<Before:Pos/binary, B:8, Rest/binary>> = Bin,
    <<Before/binary, (B bxor 1):8, Rest/binary>>.

%% First ciphertext byte: after IKE hdr, SK hdr and IV.
flip_first_ct_byte(Msg, IvLen) ->
    flip_byte(Msg, ?IKE_HDR_LEN + ?SK_HDR_LEN + IvLen).

%%====================================================================
%% Round-trips (encrypt then decrypt) per suite
%%====================================================================

%% PRF_HMAC_SHA1 = 2, PRF_HMAC_SHA2_256 = 5,
%% AUTH_HMAC_SHA1_96 = 2, AUTH_HMAC_SHA2_256_128 = 12.

cbc128_sha1_roundtrip_test() ->
    %% Full SHA-1 suite: also exercises the prf+ key-derivation loop
    %% with 20-byte PRF blocks (not a multiple of 32).
    Params = suite_params(12, 128, 2, 2),
    {Msg, _} = roundtrip(Params),
    %% RFC 2404: HMAC-SHA-1-96 truncates to 12 bytes, not 16.
    ?assertEqual(12, icv_len_of(Msg, 16, cbc_ct_len(?INNER_LEN))).

cbc192_sha256_roundtrip_test() ->
    Params = suite_params(12, 192, 5, 12),
    {Msg, _} = roundtrip(Params),
    %% RFC 4868: HMAC-SHA-256-128 truncates to 16 bytes.
    ?assertEqual(16, icv_len_of(Msg, 16, cbc_ct_len(?INNER_LEN))).

gcm128_roundtrip_test() ->
    Params = suite_params(20, 128, 5, none),
    {Msg, _} = roundtrip(Params),
    %% AEAD ICV = 16-byte GCM tag; IV is 8 bytes (RFC 5282), CT = inner + pad-len byte.
    ?assertEqual(16, icv_len_of(Msg, 8, ?INNER_LEN + 1)).

gcm192_roundtrip_test() ->
    Params = suite_params(20, 192, 5, none),
    {Msg, _} = roundtrip(Params),
    ?assertEqual(16, icv_len_of(Msg, 8, ?INNER_LEN + 1)).

gcm256_roundtrip_test() ->
    %% Field-observed regression suite baseline (AEAD, 256-bit).
    Params = suite_params(20, 256, 5, none),
    {_Msg, _} = roundtrip(Params).

cbc256_sha256_roundtrip_test() ->
    %% Field-observed Samsung suite: AES-CBC-256 + HMAC-SHA-256-128.
    Params = suite_params(12, 256, 5, 12),
    {_Msg, _} = roundtrip(Params).

cbc128_sha256_roundtrip_test() ->
    Params = suite_params(12, 128, 5, 12),
    {_Msg, _} = roundtrip(Params).

%%====================================================================
%% Tamper detection: one flipped ciphertext byte must fail integrity
%%====================================================================

sha1_tamper_fails_test() ->
    Params = suite_params(12, 128, 2, 2),
    Keys = derive_keys(Params),
    Msg = encode(Params, Keys),
    Tampered = flip_first_ct_byte(Msg, 16),
    ?assertEqual({error, icv_check_failed}, decode(Params, Keys, Tampered)).

cbc_tamper_fails_test() ->
    Params = suite_params(12, 192, 5, 12),
    Keys = derive_keys(Params),
    Msg = encode(Params, Keys),
    Tampered = flip_first_ct_byte(Msg, 16),
    ?assertEqual({error, icv_check_failed}, decode(Params, Keys, Tampered)).

gcm_tamper_fails_test() ->
    Params = suite_params(20, 128, 5, none),
    Keys = derive_keys(Params),
    Msg = encode(Params, Keys),
    Tampered = flip_first_ct_byte(Msg, 8),
    ?assertEqual({error, icv_check_failed}, decode(Params, Keys, Tampered)).

gcm192_tamper_fails_test() ->
    Params = suite_params(20, 192, 5, none),
    Keys = derive_keys(Params),
    Msg = encode(Params, Keys),
    Tampered = flip_first_ct_byte(Msg, 8),
    ?assertEqual({error, icv_check_failed}, decode(Params, Keys, Tampered)).

%%====================================================================
%% PRF known-answer test: RFC 2202 §3 test case 1 for HMAC-SHA-1
%%====================================================================

prf_sha1_rfc2202_test() ->
    Key = binary:copy(<<16#0b>>, 20),
    Data = <<"Hi There">>,
    Expected = <<16#b6, 16#17, 16#31, 16#86, 16#55, 16#05, 16#72, 16#64,
                 16#e2, 16#8b, 16#c0, 16#b6, 16#fb, 16#37, 16#8c, 16#8e,
                 16#f1, 16#46, 16#be, 16#00>>,
    ?assertEqual(Expected, epdg_ikev2_crypto:prf(sha, Key, Data)).

%%====================================================================
%% AES-XCBC: RFC 3566 §4.6 MAC test vectors (all of them). With a
%% 16-byte key the PRF equals the untruncated MAC (RFC 4434 §2), so
%% prf/3 is the algorithm under test; AUTH_AES_XCBC_96 additionally
%% truncates to the first 12 bytes.
%%====================================================================

unhex(S) ->
    << <<(binary_to_integer(<<A, B>>, 16))>> || <<A, B>> <= S >>.

iota(N) -> << <<I>> || I <- lists:seq(0, N - 1) >>.

-define(XCBC_KEY, unhex(<<"000102030405060708090a0b0c0d0e0f">>)).

aes_xcbc_rfc3566_vectors_test_() ->
    Cases = [
        {"TC1: 0-byte input", <<>>,
         <<"75f0251d528ac01c4573dfd584d79f29">>},
        {"TC2: 3-byte input", iota(3),
         <<"5b376580ae2f19afe7219ceef172756f">>},
        {"TC3: 16-byte input", iota(16),
         <<"d2a246fa349b68a79998a4394ff7a263">>},
        {"TC4: 20-byte input", iota(20),
         <<"47f51b4564966215b8985c63055ed308">>},
        {"TC5: 32-byte input", iota(32),
         <<"f54f0ec8d2b9f3d36807734bd5283fd4">>},
        {"TC6: 34-byte input", iota(34),
         <<"becbb3bccdb518a30677d5481fb6b4d8">>},
        {"TC7: 1000-byte input", binary:copy(<<0>>, 1000),
         <<"f0dafee895db30253761103b5d84528f">>}
    ],
    [{Desc,
      fun() ->
          Expected = unhex(ExpectedHex),
          Mac = epdg_ikev2_crypto:prf(aes128_xcbc, ?XCBC_KEY, Msg),
          ?assertEqual(Expected, Mac),
          %% AES-XCBC-MAC-96: first 96 bits of the full MAC.
          ?assertEqual(binary:part(Expected, 0, 12), binary:part(Mac, 0, 12))
      end}
     || {Desc, Msg, ExpectedHex} <- Cases].

%%====================================================================
%% AES-XCBC-PRF-128: RFC 4434 §2.1 test vectors (16-, 10- and 18-byte
%% keys exercise the as-is / zero-pad / reduce key rules).
%%====================================================================

aes_xcbc_prf_rfc4434_vectors_test_() ->
    Msg = iota(20),
    Cases = [
        {"16-byte key", <<"000102030405060708090a0b0c0d0e0f">>,
         <<"47f51b4564966215b8985c63055ed308">>},
        {"10-byte key", <<"00010203040506070809">>,
         <<"0fa087af7d866e7653434e602fdde835">>},
        {"18-byte key", <<"000102030405060708090a0b0c0d0e0fedcb">>,
         <<"8cd3c93ae598a9803006ffb67c40e9e4">>}
    ],
    [{Desc,
      fun() ->
          ?assertEqual(unhex(ExpectedHex),
                       epdg_ikev2_crypto:prf(aes128_xcbc, unhex(KeyHex), Msg))
      end}
     || {Desc, KeyHex, ExpectedHex} <- Cases].

%%====================================================================
%% Full AES-XCBC IKE suite round-trip: AES-CBC-128 + PRF_AES128_XCBC
%% + AUTH_AES_XCBC_96 (ESP profile, RFC 4434 / RFC 3566).
%%====================================================================

xcbc_suite_roundtrip_test() ->
    Params = suite_params(12, 128, 4, 5),
    {Msg, _} = roundtrip(Params),
    %% RFC 3566: 96-bit (12-byte) ICV truncation.
    ?assertEqual(12, icv_len_of(Msg, 16, cbc_ct_len(?INNER_LEN))).

xcbc_suite_tamper_fails_test() ->
    Params = suite_params(12, 128, 4, 5),
    Keys = derive_keys(Params),
    Msg = encode(Params, Keys),
    Tampered = flip_first_ct_byte(Msg, 16),
    ?assertEqual({error, icv_check_failed}, decode(Params, Keys, Tampered)).

%%====================================================================
%% encrypt_sk / decrypt_sk generalisation across key sizes
%%====================================================================

encrypt_sk_cbc_all_key_sizes_test_() ->
    [{atom_to_list(Alg),
      fun() ->
          Key = crypto:strong_rand_bytes(KeyLen),
          IV = crypto:strong_rand_bytes(16),
          Plain = <<"payload">>,
          Enc = epdg_ikev2_crypto:encrypt_sk(Alg, Key, IV, Plain),
          ?assertEqual(Plain, epdg_ikev2_crypto:decrypt_sk(Alg, Key, Enc, <<>>))
      end}
     || {Alg, KeyLen} <- [{aes_cbc_128, 16}, {aes_cbc_192, 24},
                          {aes_cbc_256, 32}]].

encrypt_sk_gcm_all_key_sizes_test_() ->
    [{atom_to_list(Alg),
      fun() ->
          Key = crypto:strong_rand_bytes(KeyLen),
          IV = crypto:strong_rand_bytes(12),
          Plain = <<"payload">>,
          Enc = epdg_ikev2_crypto:encrypt_sk(Alg, Key, IV, Plain),
          ?assertEqual(Plain, epdg_ikev2_crypto:decrypt_sk(Alg, Key, Enc, <<>>))
      end}
     || {Alg, KeyLen} <- [{aes_gcm_128, 16}, {aes_gcm_192, 24},
                          {aes_gcm_256, 32}]].

%%====================================================================
%% Diffie-Hellman MODP groups 14/15/16 (RFC 3526): two-sided round
%% trips must agree on the shared secret, and per RFC 7296 §3.4/§2.14
%% both the public value and the shared secret must be zero-padded to
%% the exact modulus length.
%%====================================================================

dh_roundtrip(Group, Len) ->
    {PubA, PrivA} = epdg_ikev2_crypto:dh_generate(Group),
    {PubB, PrivB} = epdg_ikev2_crypto:dh_generate(Group),
    ?assertEqual(Len, byte_size(PubA)),
    ?assertEqual(Len, byte_size(PubB)),
    SecretA = epdg_ikev2_crypto:dh_compute(Group, PubB, PrivA),
    SecretB = epdg_ikev2_crypto:dh_compute(Group, PubA, PrivB),
    ?assertEqual(SecretA, SecretB),
    ?assertEqual(Len, byte_size(SecretA)).

dh2_roundtrip_test()  -> dh_roundtrip(2, 128).
dh5_roundtrip_test()  -> dh_roundtrip(5, 192).
dh14_roundtrip_test() -> dh_roundtrip(14, 256).
dh15_roundtrip_test() -> dh_roundtrip(15, 384).
dh16_roundtrip_test() -> dh_roundtrip(16, 512).

%% RFC 2409/3526 prime sanity: expected modulus length and the
%% FFFFFFFF FFFFFFFF endpoints all these MODP primes share.
dh_prime_sanity_test_() ->
    Ends = binary:copy(<<16#FF>>, 8),
    [{lists:flatten(io_lib:format("group ~B", [G])),
      fun() ->
          P = Prime(),
          ?assertEqual(Len, byte_size(P)),
          ?assertEqual(Ends, binary:part(P, 0, 8)),
          ?assertEqual(Ends, binary:part(P, Len - 8, 8))
      end}
     || {G, Len, Prime} <- [{2,  128, fun epdg_ikev2_crypto:dh_group2_prime/0},
                            {5,  192, fun epdg_ikev2_crypto:dh_group5_prime/0},
                            {14, 256, fun epdg_ikev2_crypto:dh_group14_prime/0},
                            {15, 384, fun epdg_ikev2_crypto:dh_group15_prime/0},
                            {16, 512, fun epdg_ikev2_crypto:dh_group16_prime/0}]].

%% Deterministic padding check through the public API: with peer public
%% value g^1 = 2 and own private exponent 1 the shared secret is exactly
%% 2, which OTP returns as a single byte — dh_compute must left-pad it
%% to the full modulus length.
dh_modp_secret_padding_test_() ->
    [{lists:flatten(io_lib:format("group ~B", [G])),
      fun() ->
          Secret = epdg_ikev2_crypto:dh_compute(G, <<2>>, <<1>>),
          ?assertEqual(Len, byte_size(Secret)),
          ?assertEqual(<<0:(8 * (Len - 1)), 2:8>>, Secret)
      end}
     || {G, Len} <- [{2, 128}, {5, 192}, {14, 256}, {15, 384}, {16, 512}]].

dh_pub_len_test() ->
    ?assertEqual(128, epdg_ikev2_crypto:dh_pub_len(2)),
    ?assertEqual(192, epdg_ikev2_crypto:dh_pub_len(5)),
    ?assertEqual(256, epdg_ikev2_crypto:dh_pub_len(14)),
    ?assertEqual(384, epdg_ikev2_crypto:dh_pub_len(15)),
    ?assertEqual(512, epdg_ikev2_crypto:dh_pub_len(16)),
    ?assertEqual(32,  epdg_ikev2_crypto:dh_pub_len(31)),
    %% ECP: x | y without the point-format octet (RFC 5903 §7).
    ?assertEqual(64, epdg_ikev2_crypto:dh_pub_len(19)),
    ?assertEqual(96, epdg_ikev2_crypto:dh_pub_len(20)).

%% RFC 5903 §8.1, 256-bit random ECP group: the initiator's private key i,
%% the responder's KE payload value grx | gry and the shared secret girx.
%% The ePDG used to exchange OTP's 0x04-prefixed points (65 octets), which
%% no other IKEv2 implementation accepts: an attach with group 19 or 20
%% failed against strongSwan with "invalid DH public value size".
ecp256_rfc5903_vector_test() ->
    I   = hex("C88F01F510D9AC3F70A292DAA2316DE544E9AAB8AFE84049C62A9C57862D1433"),
    GrX = hex("D12DFB5289C8D4F81208B70270398C342296970A0BCCB74C736FC7554494BF63"),
    GrY = hex("56FBF3CA366CC23E8157854C13C58D6AAC23F046ADA30F8353E74F33039872AB"),
    Shared = hex("D6840F6B42F6EDAFD13116E0E12565202FEF8E9ECE7DCE03812464D04B9442DE"),
    ?assertEqual(Shared,
                 epdg_ikev2_crypto:dh_compute(19, <<GrX/binary, GrY/binary>>, I)).

ecp_public_value_is_x_and_y_only_test_() ->
    [{lists:flatten(io_lib:format("group ~B", [G])),
      fun() ->
          {PubA, PrivA} = epdg_ikev2_crypto:dh_generate(G),
          {PubB, PrivB} = epdg_ikev2_crypto:dh_generate(G),
          ?assertEqual(Len, byte_size(PubA)),
          ?assertEqual(epdg_ikev2_crypto:dh_compute(G, PubB, PrivA),
                       epdg_ikev2_crypto:dh_compute(G, PubA, PrivB)),
          %% The shared secret is the x coordinate alone.
          ?assertEqual(Len div 2,
                       byte_size(epdg_ikev2_crypto:dh_compute(G, PubB, PrivA))),
          %% A value in OTP's point encoding is refused, not misread.
          ?assertError(invalid_ke_length,
                       epdg_ikev2_crypto:dh_compute(G, <<4, PubB/binary>>, PrivA))
      end}
     || {G, Len} <- [{19, 64}, {20, 96}]].

hex(Str) -> binary:decode_hex(list_to_binary(Str)).

%%====================================================================
%% RFC 8784 PPK stage
%%
%% The RFC has no test vectors. The expected values below were computed
%% outside this code base (Python hmac, prf+ per RFC 7296 §2.13) with
%% PPK = 0x40..0x5f, SK_d' = 0x01.., SK_pi' = 0x02.., SK_pr' = 0x03..
%% A peer derives the same three keys or the tunnel does not come up:
%% SK_pi/SK_pr feed the AUTH payloads and SK_d the ESP keys.
%%====================================================================

ppk_keys(Len) ->
    #{skeyseed => <<"seed">>,
      sk_d  => binary:copy(<<1>>, Len),
      sk_pi => binary:copy(<<2>>, Len),
      sk_pr => binary:copy(<<3>>, Len),
      sk_ai => <<"ai">>, sk_ar => <<"ar">>,
      sk_ei => <<"ei">>, sk_er => <<"er">>}.

ppk() -> list_to_binary(lists:seq(16#40, 16#5f)).

apply_ppk_known_answer_test_() ->
    [?_assertMatch(#{sk_d := D, sk_pi := Pi, sk_pr := Pr},
                   epdg_ikev2_crypto:apply_ppk(PRF, ppk(), ppk_keys(Len)))
     || {PRF, Len, D, Pi, Pr} <-
        [{sha256, 32,
          binary:decode_hex(<<"4539995E124C61583B8962F404AE6E56430E90FB78CE720E016B2AF73BE13AFD">>),
          binary:decode_hex(<<"713494150EE9F17B324EE01E50C448D255660C516C9886CCA58CA5B26448DE1B">>),
          binary:decode_hex(<<"CE5D24482D6C5E06C64DC66C722E4E222B10194071FD57128D2E008E301F1D3D">>)},
         {sha384, 48,
          binary:decode_hex(<<"BB1D5E054FDCEDC85B51D1BD9158F35AA374DDE4ECF9782DDD1C6C8D9F0D320732E30828B1D92254E09E0B8DCCBA215B">>),
          binary:decode_hex(<<"8752A76846FFD92B2064156F1080E0E33D8BC4454EEC4099D6EBE7093193A83F2626D7BB7FE0562D6023F524803A3754">>),
          binary:decode_hex(<<"06BFEB809789D181BC09F402CCE8ACC814BD8E106BC00884A3013F1F0847D7416BEF59E4AB25FBE46FB9413FDFE38D46">>)},
         {sha512, 64,
          binary:decode_hex(<<"D4BAED9616387FF1E54AA162AAC722F0E0FDCD99FBB3AA7BF6C6F75987FCB922FB4D99756BE240D62D32CE3A3AF610C0B2C63FE6585C2C51AE83A008A2D416D0">>),
          binary:decode_hex(<<"C1FE2D3CDAA26AE6642CD83C0C82F5D37A9AFE2E77D06CFA68CA214EDA13C33310C1BA4F5FBDA9212A6712867C40BE47BBC1D7A5C6173F9B98CB02A0BB449C90">>),
          binary:decode_hex(<<"D8169704CEEC86E43955D4996E8C0736120B9F0158A008C7228209AC50DCE0BCB2C7801E0A4BB053ADB159BC46CC113A4447DE779BEFB3658CECE1D62944A4BA">>)}]].

%% RFC 8784 §3: the encryption and integrity keys of the initial IKE SA
%% are not changed, or the peers could no longer read each other's
%% IKE_AUTH messages.
apply_ppk_leaves_sk_e_and_sk_a_test() ->
    Before = ppk_keys(32),
    After = epdg_ikev2_crypto:apply_ppk(sha256, ppk(), Before),
    ?assertEqual(maps:with([sk_ai, sk_ar, sk_ei, sk_er, skeyseed], Before),
                 maps:with([sk_ai, sk_ar, sk_ei, sk_er, skeyseed], After)).

%% PRF_AES128_XCBC has a 16-byte key and output; a 32-byte PPK must be
%% accepted (RFC 4434 key reduction) and the key length must stay 16.
apply_ppk_aes_xcbc_keeps_length_test() ->
    #{sk_d := D, sk_pi := Pi, sk_pr := Pr} =
        epdg_ikev2_crypto:apply_ppk(aes128_xcbc, ppk(), ppk_keys(16)),
    ?assertEqual([16, 16, 16], [byte_size(K) || K <- [D, Pi, Pr]]),
    ?assertNotEqual(binary:copy(<<1>>, 16), D).
