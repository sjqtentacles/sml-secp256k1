(* demo.sml - deterministic secp256k1 ECDSA/Schnorr walkthrough using only
   fixed, publicly known test vectors (RFC 6979 / BIP-340). No randomness,
   no wall clock, no filesystem or network I/O. *)

structure C = Secp256k1

val () = print "sml-secp256k1 demo\n"

val sk1 = valOf (C.fromHex
  "0000000000000000000000000000000000000000000000000000000000000001")
val pk1 = C.pubkey sk1
val () = print ("pubkey(1) compressed        = " ^ C.toHex pk1 ^ "\n")
val () = print ("  matches generator point G = "
                ^ Bool.toString (C.toHex pk1 =
                    "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")
                ^ "\n")

val pk1u = C.pubkeyU sk1
val () = print ("compress(pubkeyU(1)) = pubkey(1)   = "
                ^ Bool.toString (C.toHex (C.compress pk1u) = C.toHex pk1) ^ "\n")
val () = print ("decompress(pubkey(1)) = pubkeyU(1)  = "
                ^ Bool.toString (C.toHex (C.decompress pk1) = C.toHex pk1u) ^ "\n")

(* ECDSA: RFC 6979 deterministic nonce, fixed secret key and message hash. *)
val msgHash = valOf (C.fromHex
  "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
val der = C.ecdsaSign sk1 msgHash
val () = print ("ECDSA sign(sk1, fixed hash) verifies = "
                ^ Bool.toString (C.ecdsaVerify pk1 msgHash der) ^ "\n")

(* BIP-340 Schnorr official test vector 0 (aux_rand = 0, so deterministic). *)
val sk3 = valOf (C.fromHex
  "0000000000000000000000000000000000000000000000000000000000000003")
val xonly = valOf (C.fromHex
  "f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9")
val msg0 = valOf (C.fromHex
  "0000000000000000000000000000000000000000000000000000000000000000")
val sig0 = C.schnorrSign sk3 msg0
val () = print ("Schnorr sign(BIP-340 vector 0) verifies = "
                ^ Bool.toString (C.schnorrVerify xonly msg0 sig0) ^ "\n")

(* toHex / fromHex roundtrip on a raw key. *)
val () = print ("toHex/fromHex roundtrip(sk1) holds   = "
                ^ Bool.toString (valOf (C.fromHex (C.toHex sk1)) = sk1) ^ "\n")
