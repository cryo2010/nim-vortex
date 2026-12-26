## Basic authentication against a users file:
##
##   name:role:pbkdf2-sha256$<iterations>$<salt hex>$<hash hex>
##
## with role `ro` or `rw`; `registry passwd` prints such a line. Registry clients
## send the password with every request, so a verified one is remembered, as a
## keyed hash that is worth nothing outside this process.

import std/[strutils, base64, tables, locks, sysrand]
import pkg/nimcrypto/[sha2, pbkdf2]
import ./content

type
  Role* = enum
    noAccess, readOnly = "ro", readWrite = "rw"

  User = object
    name: string
    role: Role
    iterations: int
    salt, hash: seq[byte]

  Credentials* = object
    name*, password*: string

const
  scheme = "pbkdf2-sha256"
  defaultIterations = 600_000

var
  users: seq[User]                    ## set before serving, then read only
  cacheKey: string
  verifiedLock: Lock
  verified: Table[string, Role]       ## at most one entry for each user

proc derive(password: string, salt: seq[byte], iterations: int): seq[byte] =
  pbkdf2(sha256, password.toOpenArrayByte(0, password.high), salt, iterations, 32)

proc bytesOf(hex: string): seq[byte] =
  for c in parseHexStr(hex): result.add byte(c)

proc hexOf(b: openArray[byte]): string =
  for x in b: result.add toHex(x).toLowerAscii

proc validUserName(s: string): bool =
  if s.len notin 1 .. 64: return false
  for c in s:
    if c notin {'a'..'z', 'A'..'Z', '0'..'9', '.', '_', '-', '@'}: return false
  true

proc userLine*(name: string, role: Role, password: string): string =
  ## A line for the users file.
  if not name.validUserName or role == noAccess or password.len == 0:
    raise newException(ValueError, "invalid user name, role or empty password")
  let salt = urandom(16)
  name & ":" & $role & ":" & scheme & "$" & $defaultIterations & "$" &
    hexOf(salt) & "$" & hexOf(derive(password, salt, defaultIterations))

proc loadUsers*(text: string) =
  ## Raises ValueError for a line that is not understood, or if there is no user.
  users = @[]
  for n, raw in pairs(text.splitLines):
    let line = raw.strip
    if line.len == 0 or line[0] == '#': continue
    try:
      let fields = line.split(':')
      let hash = fields[2].split('$')
      if fields.len != 3 or hash.len != 4 or hash[0] != scheme or
          not fields[0].validUserName: raise newException(ValueError, "")
      users.add User(name: fields[0],
                     role: (if fields[1] == "rw": readWrite
                            elif fields[1] == "ro": readOnly
                            else: raise newException(ValueError, "")),
                     iterations: parseInt(hash[1]),
                     salt: bytesOf(hash[2]), hash: bytesOf(hash[3]))
      if users[^1].iterations < 1 or users[^1].hash.len != 32:
        raise newException(ValueError, "")
    except ValueError, IndexDefect:
      raise newException(ValueError, "users file: line " & $(n + 1) & " is invalid")
  if users.len == 0: raise newException(ValueError, "users file: no users")
  cacheKey = newString(32)
  for i, b in urandom(32): cacheKey[i] = char(b)
  initLock(verifiedLock)

proc parseBasic*(header: string, c: var Credentials): bool =
  const prefix = "basic "
  if header.len > 1024 or not header.toLowerAscii.startsWith(prefix): return false
  try:
    let pair = decode(header.substr(prefix.len).strip)
    let colon = pair.find(':')
    if colon < 1: return false
    c = Credentials(name: pair.substr(0, colon - 1), password: pair.substr(colon + 1))
    true
  except ValueError: false

proc cacheEntry(c: Credentials): string {.gcsafe.} =
  {.gcsafe.}:
    var inner = initHash(sha256Alg)       # HMAC would do; both parts are fixed size
    inner.update(c.name & "\0" & c.password)
    var outer = initHash(sha256Alg)
    outer.update(cacheKey)
    outer.update(inner.digest.hex)
    outer.digest.hex

proc knownRole*(c: Credentials): Role {.gcsafe.} =
  ## `noAccess` if this password was not verified yet.
  let entry = cacheEntry(c)
  {.gcsafe.}:
    withLock(verifiedLock): result = verified.getOrDefault(entry, noAccess)

proc verify*(c: Credentials): Role {.gcsafe.} =
  ## Slow on purpose: call it on a worker. An unknown name costs as much as a
  ## wrong password.
  {.gcsafe.}:
    var user = User(iterations: defaultIterations, salt: newSeq[byte](16),
                    hash: newSeq[byte](32))
    for u in users:
      if u.name == c.name: user = u
    let actual = derive(c.password, user.salt, user.iterations)
    var difference = 0'u8
    for i in 0 ..< actual.len: difference = difference or (actual[i] xor user.hash[i])
    if difference != 0 or user.role == noAccess: return noAccess
    let entry = cacheEntry(c)
    withLock(verifiedLock): verified[entry] = user.role
    user.role
