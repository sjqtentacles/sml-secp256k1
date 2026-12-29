# sml-secp256k1

[![CI](https://github.com/sjqtentacles/sml-secp256k1/actions/workflows/ci.yml/badge.svg)](https://github.com/sjqtentacles/sml-secp256k1/actions/workflows/ci.yml)

ECDSA and Schnorr (BIP-340) signatures over secp256k1 in pure Standard ML.

Built on [`sml-codec`](https://github.com/sjqtentacles/sml-codec) (SHA-256,
Base16) and [`sml-crypto`](https://github.com/sjqtentacles/sml-crypto)
(HMAC-SHA256 for RFC 6979). All field and scalar arithmetic uses `IntInf`, so
the library builds and runs identically under both MLton and Poly/ML.
Correctness and dual-compiler portability are the goals; it is not optimized or
hardened for production use.

## Features

- Compressed (33-byte) and uncompressed (65-byte) public-key derivation
- `compress` / `decompress` with on-curve `y` recovery (`p ≡ 3 mod 4` sqrt)
- ECDSA with **RFC 6979** deterministic nonces, low-`s` normalization, and
  DER-encoded signatures
- Schnorr signatures per **BIP-340** (x-only keys, tagged hashes); matches the
  official BIP-340 test vectors byte-for-byte
- `toHex` / `fromHex` convenience for the raw byte representations
  (`fromHex (toHex b) = SOME b`)

All keys, hashes, and signatures are raw byte strings (one byte per `char`).

## Installation

```
smlpkg add github.com/sjqtentacles/sml-secp256k1
smlpkg sync
```

## Usage

```sml
(* Local hex helpers for the examples. *)
fun hexDigit c =
  if c >= #"0" andalso c <= #"9" then Char.ord c - 48
  else if c >= #"a" andalso c <= #"f" then Char.ord c - 87
  else Char.ord c - 55
fun fromHex s =
  let
    fun loop [] = []
      | loop (a :: b :: rest) = chr (hexDigit a * 16 + hexDigit b) :: loop rest
      | loop _ = raise Fail "odd-length hex"
  in implode (loop (explode s)) end

(* Public-key derivation: secret key 1 -> generator point G. *)
val sk = fromHex "0000000000000000000000000000000000000000000000000000000000000001"
val pkCompressed   = Secp256k1.pubkey  sk   (* 33 bytes, 0x02/0x03 prefix *)
val pkUncompressed = Secp256k1.pubkeyU sk   (* 65 bytes, 0x04 prefix      *)

(* compress / decompress are inverses. *)
val () = if Secp256k1.compress (Secp256k1.decompress pkCompressed) = pkCompressed
         then () else raise Fail "roundtrip"

(* ECDSA: deterministic sign (RFC 6979) then verify a 32-byte message hash. *)
val msgHash = Sha256.digest "attack at dawn"
val der     = Secp256k1.ecdsaSign sk msgHash
val ok      = Secp256k1.ecdsaVerify pkCompressed msgHash der   (* true *)

(* Schnorr (BIP-340): 32-byte x-only public key, 64-byte signature. *)
val sk3   = fromHex "0000000000000000000000000000000000000000000000000000000000000003"
val xonly = fromHex "f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9"
val msg   = fromHex "0000000000000000000000000000000000000000000000000000000000000000"
val sig   = Secp256k1.schnorrSign sk3 msg
val good  = Secp256k1.schnorrVerify xonly msg sig              (* true *)
```

### Notes

- ECDSA signatures are DER-encoded; `ecdsaVerify` accepts strict DER only
  (BIP-66), a 32-byte hash, and a public key that is on the curve. Signing is
  deterministic (RFC 6979) and emits low-`s` signatures.
- Schnorr signing uses `aux_rand = 0` (all-zero), matching BIP-340 test
  vector 0 exactly. `schnorrVerify` accepts any valid BIP-340 signature,
  including vectors generated with non-zero `aux_rand`.

## Example

`make example` builds and runs [`examples/demo.sml`](examples/demo.sml), which
derives the compressed/uncompressed public key for secret key `1` (the
generator point `G`), round-trips it through `compress`/`decompress`, runs an
ECDSA sign→verify with a fixed message hash, and runs a Schnorr sign→verify
against official BIP-340 test vector 0 (output is byte-identical under MLton
and Poly/ML):

```
sml-secp256k1 demo
pubkey(1) compressed        = 0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798
  matches generator point G = true
compress(pubkeyU(1)) = pubkey(1)   = true
decompress(pubkey(1)) = pubkeyU(1)  = true
ECDSA sign(sk1, fixed hash) verifies = true
Schnorr sign(BIP-340 vector 0) verifies = true
toHex/fromHex roundtrip(sk1) holds   = true
```

## Testing

```
make test       # MLton
make test-poly  # Poly/ML
```

Both compilers run the same suite: constants, public-key vectors,
compress/decompress roundtrips, ECDSA sign→verify with tamper detection, and
the official BIP-340 Schnorr vectors with tamper detection.

## License

MIT
