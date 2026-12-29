(* test.sml — sml-secp256k1 test suite.

   Local hex helpers keep the tests self-contained. Sections:
     1. Constants
     2. Public-key derivation (known vectors)
     3. compress / decompress roundtrips
     4. ECDSA sign -> verify roundtrip + tamper detection
     5. Schnorr BIP-340 official vector 0 + roundtrip
     6. Schnorr tamper detection
     7. Hex helpers
     8. Refused input: keys off the curve, lax DER, wrong lengths *)

structure Tests =
struct
  open Harness

  (* ---- local hex helpers ---- *)
  fun hexDigit c =
    if c >= #"0" andalso c <= #"9" then Char.ord c - Char.ord #"0"
    else if c >= #"a" andalso c <= #"f" then Char.ord c - Char.ord #"a" + 10
    else if c >= #"A" andalso c <= #"F" then Char.ord c - Char.ord #"A" + 10
    else raise Fail ("bad hex digit: " ^ str c)

  fun fromHex s =
    let
      val cs = explode s
      fun loop [] = []
        | loop (a :: b :: rest) =
            chr (hexDigit a * 16 + hexDigit b) :: loop rest
        | loop [_] = raise Fail "odd-length hex"
    in implode (loop cs) end

  val hexTab = "0123456789abcdef"
  fun toHex s =
    String.concat
      (List.map
         (fn c =>
            let val b = Char.ord c
            in implode [String.sub (hexTab, b div 16),
                        String.sub (hexTab, b mod 16)]
            end)
         (explode s))

  (* flip the low bit of the last byte of a byte string *)
  fun flipLast s =
    let
      val n = String.size s
      val last = String.sub (s, n - 1)
      val flipped = chr (Word.toInt (Word.xorb (Word.fromInt (Char.ord last), 0w1)))
    in String.substring (s, 0, n - 1) ^ str flipped end

  (* flip a byte in the middle of a string at index i *)
  fun flipAt s i =
    let
      val c = String.sub (s, i)
      val flipped = chr (Word.toInt (Word.xorb (Word.fromInt (Char.ord c), 0w1)))
    in String.substring (s, 0, i) ^ str flipped ^ String.extract (s, i + 1, NONE) end

  fun runSection1 () =
    let in
      section "constants";
      checkInt "scalarSize = 32" (32, Secp256k1.scalarSize);
      checkInt "publicKeySize = 33" (33, Secp256k1.publicKeySize)
    end

  fun runSection2 () =
    let
      val sk1 = fromHex "0000000000000000000000000000000000000000000000000000000000000001"
      val sk2 = fromHex "0000000000000000000000000000000000000000000000000000000000000002"
      val pk1 = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
      val pk2 = "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5"
    in
      section "pubkey derivation";
      checkString "pubkey(1) = G compressed" (pk1, toHex (Secp256k1.pubkey sk1));
      checkString "pubkey(2) = 2G compressed" (pk2, toHex (Secp256k1.pubkey sk2));
      (* uncompressed pubkey(1) is 0x04 || Gx || Gy *)
      let
        val u = Secp256k1.pubkeyU sk1
        val expected =
          "04" ^
          "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798" ^
          "483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8"
      in
        checkInt "pubkeyU length 65" (65, String.size u);
        checkString "pubkeyU(1) = 04||Gx||Gy" (expected, toHex u)
      end
    end

  fun runSection3 () =
    let
      val sk = fromHex "00000000000000000000000000000000000000000000000000000000000000ab"
      val pkC = Secp256k1.pubkey sk
      val pkU = Secp256k1.pubkeyU sk
    in
      section "compress / decompress";
      checkInt "compressed length 33" (33, String.size pkC);
      checkInt "uncompressed length 65" (65, String.size pkU);
      checkString "decompress(compress) roundtrip"
        (toHex pkU, toHex (Secp256k1.decompress pkC));
      checkString "compress(uncompress) roundtrip"
        (toHex pkC, toHex (Secp256k1.compress pkU));
      checkString "compress(decompress(c)) = c"
        (toHex pkC, toHex (Secp256k1.compress (Secp256k1.decompress pkC)))
    end

  fun runSection4 () =
    let
      val sk = fromHex "00000000000000000000000000000000000000000000000000000000000000ab"
      val pk = Secp256k1.pubkey sk
      val msg = Sha256.digest "hello secp256k1 ecdsa"
      val sg = Secp256k1.ecdsaSign sk msg
      val msgBad = flipLast msg
    in
      section "ECDSA sign/verify";
      check "ecdsaVerify of fresh signature" (Secp256k1.ecdsaVerify pk msg sg);
      check "ecdsaVerify fails on flipped hash"
        (not (Secp256k1.ecdsaVerify pk msgBad sg));
      check "ecdsaVerify fails on flipped signature byte"
        (not (Secp256k1.ecdsaVerify pk msg (flipAt sg (String.size sg div 2))));
      (* determinism: RFC 6979 -> same signature each time *)
      checkString "ecdsaSign is deterministic"
        (toHex sg, toHex (Secp256k1.ecdsaSign sk msg))
    end

  fun runSection5 () =
    let
      (* BIP-340 official test vector 0 *)
      val sk = fromHex "0000000000000000000000000000000000000000000000000000000000000003"
      val xonly = fromHex "f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9"
      val msg = fromHex "0000000000000000000000000000000000000000000000000000000000000000"
      val expectedSig =
        "e907831f80848d1069a5371b402410364bdf1c5f8307b0084c55f1ce2dca8215" ^
        "25f66a4a85ea8b71e482a74f382d2ce5ebeee8fdb2172f477df4900d310536c0"
      val sg = Secp256k1.schnorrSign sk msg
      (* official vector 1 uses aux_rand != 0; our signer only supports
         aux_rand = 0, so we exercise it as a verify-only known-answer. *)
      val xonly1 = fromHex "dff1d77f2a671c5f36183726db2341be58feae1da2deced843240f7b502ba659"
      val msg1 = fromHex "243f6a8885a308d313198a2e03707344a4093822299f31d0082efa98ec4e6c89"
      val sig1 = fromHex ("6896bd60eeae296db48a229ff71dfe071bde413e6d43f917dc8dcf8c78de3341" ^
                          "8906d11ac976abccb20b091292bff4ea897efcb639ea871cfa95f6de339e4b0a")
    in
      section "Schnorr BIP-340 vector 0";
      check "schnorrVerify official vector 0"
        (Secp256k1.schnorrVerify xonly msg (fromHex expectedSig));
      checkString "schnorrSign matches official vector 0"
        (expectedSig, toHex sg);
      check "schnorrSign then schnorrVerify roundtrip"
        (Secp256k1.schnorrVerify xonly msg sg);
      check "schnorrVerify official vector 1"
        (Secp256k1.schnorrVerify xonly1 msg1 sig1)
    end

  fun runSection6 () =
    let
      val sk = fromHex "0000000000000000000000000000000000000000000000000000000000000003"
      val xonly = fromHex "f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9"
      val msg = fromHex "0000000000000000000000000000000000000000000000000000000000000000"
      val sg = Secp256k1.schnorrSign sk msg
    in
      section "Schnorr tamper detection";
      check "schnorrVerify fails on flipped signature byte"
        (not (Secp256k1.schnorrVerify xonly msg (flipAt sg 10)));
      check "schnorrVerify fails on flipped message"
        (not (Secp256k1.schnorrVerify xonly (flipLast msg) sg))
    end

  fun runSection7 () =
    let
      val sk = fromHex "00000000000000000000000000000000000000000000000000000000000000ab"
      val pk = Secp256k1.pubkey sk
      val pkU = Secp256k1.pubkeyU sk
      (* known compressed public key for sk = 1 (the generator point G) *)
      val g1Hex = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
      val g1 = Secp256k1.pubkey
                 (fromHex "0000000000000000000000000000000000000000000000000000000000000001")
    in
      section "hex helpers";
      (* fixed vector: toHex of the generator's compressed pubkey *)
      checkString "toHex(pubkey(1)) = G compressed hex" (g1Hex, Secp256k1.toHex g1);
      (* round-trip: fromHex (toHex b) = SOME b for keys/sigs *)
      checkBool "fromHex(toHex sk) = SOME sk" (true, Secp256k1.fromHex (Secp256k1.toHex sk) = SOME sk);
      checkBool "fromHex(toHex pk) = SOME pk" (true, Secp256k1.fromHex (Secp256k1.toHex pk) = SOME pk);
      checkBool "fromHex(toHex pkU) = SOME pkU" (true, Secp256k1.fromHex (Secp256k1.toHex pkU) = SOME pkU);
      (* matches the test's local hex helper *)
      checkString "toHex agrees with local toHex" (toHex pk, Secp256k1.toHex pk);
      (* malformed input -> NONE *)
      checkBool "fromHex odd-length = NONE" (true, Secp256k1.fromHex "abc" = NONE);
      checkBool "fromHex non-hex = NONE" (true, Secp256k1.fromHex "zz" = NONE)
    end

  (* Input that must be refused. *)
  fun runSection8 () =
    let
      val {pubkey, pubkeyU, ecdsaSign, ecdsaVerify, schnorrSign, compress, decompress} =
        {pubkey = Secp256k1.pubkey, pubkeyU = Secp256k1.pubkeyU,
         ecdsaSign = Secp256k1.ecdsaSign, ecdsaVerify = Secp256k1.ecdsaVerify,
         schnorrSign = Secp256k1.schnorrSign, compress = Secp256k1.compress,
         decompress = Secp256k1.decompress}
      fun zeros k = String.implode (List.tabulate (k, fn _ => chr 0))
      fun raisesFail name f =
        check name ((ignore (f () : string); false) handle Fail _ => true | _ => false)
      fun byte k = str (chr k)
      val sk = fromHex "00000000000000000000000000000000000000000000000000000000000000ab"
      val pk = pubkey sk
      val pkU = pubkeyU sk
      val h = Sha256.digest "attack at dawn"
      val der = ecdsaSign sk h
      fun verifies d = ecdsaVerify pk h d

      (* split der into the contents of r and s, and build one from parts *)
      val rLen = Char.ord (String.sub (der, 3))
      val r = String.substring (der, 4, rLen)
      val s = String.extract (der, 6 + rLen, NONE)
      fun tlv (tag, body) = byte tag ^ byte (size body) ^ body
      fun sigOf (r, s) = tlv (0x30, tlv (2, r) ^ tlv (2, s))
      val order = fromHex "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141"
      val gx = fromHex "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
      val gy = fromHex "483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8"
      val pPlus1 = fromHex "fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc30"
      val fieldP = fromHex "fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f"
      (* a compressed key with x = 1: 1 + 7 = 8 is a square mod p *)
      val x1 = byte 2 ^ zeros 31 ^ byte 1
    in
      section "public keys off the curve";
      (* r = Gx and s = the hash make u1*G = G; with Q = (0,0) the u2*Q term
         vanished, so anyone could sign *)
      check "forgery with the key (0,0)"
        (not (ecdsaVerify (byte 4 ^ zeros 64) h (sigOf (gx, byte 0 ^ h))));
      raisesFail "compress (0,0)" (fn () => compress (byte 4 ^ zeros 64));
      raisesFail "compress with y off by one" (fn () => compress (flipLast pkU));
      check "verify with y off by one" (not (ecdsaVerify (flipLast pkU) h der));
      check "uncompressed key verifies" (ecdsaVerify pkU h der);
      check "x = 1 decompresses" (compress (decompress x1) = x1);
      raisesFail "x = p + 1" (fn () => decompress (byte 2 ^ pPlus1));
      raisesFail "x = p" (fn () => decompress (byte 2 ^ fieldP));
      raisesFail "x = p + 1 uncompressed"
        (fn () => compress (byte 4 ^ pPlus1 ^ String.extract (decompress x1, 33, NONE)));
      raisesFail "bad prefix" (fn () => compress (byte 6 ^ gx ^ gy));

      section "strict DER (BIP-66)";
      check "rebuilt signature is the original" (sigOf (r, s) = der andalso verifies der);
      check "byte after s" (not (verifies (tlv (0x30, tlv (2, r) ^ tlv (2, s) ^ byte 0))));
      check "byte after the sequence" (not (verifies (der ^ byte 0)));
      check "padded r" (not (verifies (sigOf (byte 0 ^ r, s))));
      check "padded s" (not (verifies (sigOf (r, byte 0 ^ s))));
      (* n - s is also valid for ECDSA; it has the top bit set, so needs 00 *)
      let
        fun sub1 (a, b, borrow) =
          let val d = Char.ord a - Char.ord b - borrow
          in if d < 0 then (chr (d + 256), 1) else (chr d, 0) end
        val s32 = zeros (32 - size s) ^ s
        val (cs, _) = ListPair.foldr
          (fn (a, b, (acc, bor)) =>
             let val (c, bor') = sub1 (a, b, bor) in (c :: acc, bor') end)
          ([], 0) (explode order, explode s32)
        val high = implode cs
      in
        check "high s with its 00 is valid" (verifies (sigOf (r, byte 0 ^ high)));
        check "high s without it is negative" (not (verifies (sigOf (r, high))))
      end;
      check "long-form length"
        (not (verifies (byte 0x30 ^ byte 0x81 ^ String.extract (der, 1, NONE))));
      check "empty integer" (not (verifies (sigOf (r, ""))));
      check "wrong tag for s" (not (verifies (tlv (0x30, tlv (2, r) ^ tlv (3, s)))));
      check "every truncation is refused"
        (List.all (fn k => not (verifies (String.substring (der, 0, k))))
           (List.tabulate (size der, fn k => k)));

      section "input lengths";
      check "33-byte hash" (not (ecdsaVerify pk (byte 0 ^ h) der));
      check "31-byte hash" (not (ecdsaVerify pk (String.substring (h, 0, 31)) der));
      raisesFail "sign an empty hash" (fn () => ecdsaSign sk "");
      raisesFail "sign a 33-byte hash" (fn () => ecdsaSign sk (byte 0 ^ h));
      raisesFail "1-byte secret key" (fn () => pubkey (byte 1));
      raisesFail "33-byte secret key" (fn () => pubkeyU (byte 0 ^ sk));
      raisesFail "33-byte secret key, ECDSA" (fn () => ecdsaSign (byte 0 ^ sk) h);
      raisesFail "33-byte secret key, Schnorr" (fn () => schnorrSign (byte 0 ^ sk) h);
      raisesFail "secret key n" (fn () => pubkey order);

      (* RFC 6979 section 2.3.4: the hash is reduced mod n for the nonce.
         Expected values: OpenSSL, deterministic ECDSA, with s made low. *)
      section "nonce for a hash >= n";
      let
        val three = zeros 31 ^ byte 3
        fun signs name hash want = check name (Secp256k1.toHex (ecdsaSign three hash) = want)
      in
        signs "hash = 2^256 - 1" (String.implode (List.tabulate (32, fn _ => chr 255)))
          ("304502210080c3bb67a6c5c84f966787347ed61e0e71e9a572e5085ea784ae43a9c2d3557102"
           ^ "204f641a58c1b0b300bc09fe739be2f56aa4b1a6372b24b09f37037f13c01a826e");
        check "hash = n signs like hash = 0" (ecdsaSign three order = ecdsaSign three (zeros 32))
      end
    end

  fun run () =
    (reset ();
     runSection1 ();
     runSection2 ();
     runSection3 ();
     runSection4 ();
     runSection5 ();
     runSection6 ();
     runSection7 ();
     runSection8 ();
     Harness.run ())
end
