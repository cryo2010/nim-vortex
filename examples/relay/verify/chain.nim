## The chains the events are part of. The data of event n is the JSON string
##   "<lane> <n> <sent> <hash> <padding>"
## where hash = SHA-256(hash of event n-1, lane, n, sent, padding). A subscriber works
## the hashes out from what it received, so a lost, repeated, altered or swapped
## event cannot go unnoticed.
##
## A chain needs the answer to one publish before the next, and with it a disk sync
## in Redis. Several lanes at once, each a chain of its own, keep the rate up.

import std/strutils

proc SHA256(d: cstring, n: csize_t, md: ptr uint8): ptr uint8
  {.importc, header: "<openssl/sha.h>".}

type
  Link* = object
    n*: int
    hash*: string
  Chains* = seq[Link]          ## by lane

const firstHash* = "0"

proc digest(previous: string, lane, n: int, sent, padding: string): string =
  let text = previous & " " & $lane & " " & $n & " " & sent & " " & padding
  var md: array[32, uint8]
  discard SHA256(text.cstring, csize_t(text.len), addr md[0])
  const hex = "0123456789abcdef"
  for i in 0 ..< 16:
    result.add hex[md[i] shr 4]
    result.add hex[md[i] and 15]

proc extend*(link: var Link, lane: int, sent, padding: string): string =
  ## The lane's next event's data, as JSON.
  if link.n == 0: link.hash = firstHash
  inc link.n
  link.hash = digest(link.hash, lane, link.n, sent, padding)
  "\"" & $lane & " " & $link.n & " " & sent & " " & link.hash & " " & padding & "\""

proc follow*(chains: var Chains, data: string): tuple[error, sent: string] =
  ## Check that `data` is the event after the last one of its lane, and move on.
  let part = data.strip(chars = {'"'}).split(' ')
  var lane = -1
  if part.len == 5 and part[0].len in 1 .. 3 and part[0].allCharsInSet(Digits):
    lane = parseInt(part[0])
  if lane notin 0 ..< chains.len: return ("not an event of a chain: " & data, "")
  template link: Link = chains[lane]
  let n = link.n + 1
  let at = " of lane " & $lane
  if part[1] != $n: return ("expected event " & $n & at & ", got " & part[1], "")
  if link.n == 0: link.hash = firstHash
  let want = digest(link.hash, lane, n, part[2], part[4])
  if part[3] != want: return ("hash of event " & $n & at & " does not match", "")
  link.n = n
  link.hash = want
  ("", part[2])

proc `$`*(chains: Chains): string =
  for l in chains: result.add $l.n & ":" & l.hash & " "
