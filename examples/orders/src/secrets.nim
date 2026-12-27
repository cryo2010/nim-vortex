## Random ids, hashes, password hashing and the signed session cookie.

import std/[options, strutils, sysrand]
import nimcrypto/sha2
import vortex

const
  cookieName* = "__Host-session"
  scryptN = 16384'u64           # 16 MiB, five passes: an OWASP baseline
  scryptR = 8'u64
  scryptP = 5'u64

proc EVP_PBE_scrypt(pass: cstring, passLen: csize_t, salt: cstring, saltLen: csize_t,
                    n, r, p, maxMem: uint64, key: ptr byte, keyLen: csize_t): cint
  {.importc, cdecl.}            # from the libcrypto vortex links

proc randomHex*(bytes: int): string =
  for b in urandom(bytes): result.add toLowerAscii(toHex(b))

proc sha256Hex*(data: string): string = toLowerAscii($sha256.digest(data))

proc sameSecret*(a, b: string): bool =
  ## Compares in a time that says nothing about where the two differ.
  let (x, y) = (sha256.digest(a), sha256.digest(b))
  var diff = 0'u8
  for i in 0 ..< x.data.len: diff = diff or (x.data[i] xor y.data[i])
  diff == 0

proc scrypt(password, salt: string): string =
  var key: array[32, byte]
  if EVP_PBE_scrypt(password.cstring, csize_t(password.len), salt.cstring,
                    csize_t(salt.len), scryptN, scryptR, scryptP,
                    64 * 1024 * 1024, addr key[0], csize_t(key.len)) != 1:
    raise newException(OSError, "scrypt failed")
  for b in key: result.add toLowerAscii(toHex(b))

proc hashPassword*(password: string): string =
  let salt = randomHex(16)
  "scrypt$" & salt & "$" & scrypt(password, salt)

proc checkPassword*(password, hash: string): bool =
  ## With `hash` "" (no such user) it takes as long, and fails.
  let parts = hash.split('$')
  if parts.len != 3:
    discard scrypt(password, "no such user")
    return false
  sameSecret(scrypt(password, parts[1]), parts[2])

proc sessionCookie*(id: string, secrets: seq[string], maxAge: int): (string, string) =
  setSignedCookie(cookieName, id, secrets[0], maxAge = maxAge)

proc clearedCookie*(): (string, string) = setCookie(cookieName, "", maxAge = 0)

proc sessionId*(req: Request, secrets: seq[string]): string =
  ## The id in a session cookie that one of `secrets` signed; "" without one.
  for s in secrets:
    let id = req.cookies.signed(cookieName, s)
    if id.isSome: return id.get
