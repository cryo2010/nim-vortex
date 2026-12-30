## Datagrams for another loop's connection (#472).
##
## Each loop has a UDP socket of its own on the one port, and the kernel picks the
## socket by a hash of the client's address and port. When those change (a NAT
## that gives the client another port, a phone that leaves the wifi), QUIC goes on
## with the same connection, but its packets now reach whichever loop the new hash
## names. So the ids we give a connection say which loop has it (cidLoop in the
## shim), and that loop gets the packet through its inbox here.
##
## Only what reaches the wrong loop comes this way. The rest costs its loop one
## relaxed load of `count` per drive.
##
## An inbox is bounded and drops what does not fit, as a socket's receive buffer
## does. Only an id that decrypts gets a packet into one, so to fill it a client
## has to use connections of its own.
##
## In shared memory, made by startServer and freed once all loop threads are gone.
## Only loop threads use it.

import std/[atomics, locks]
import ../connection
import ../transport/ossl_link

const
  maxQueued* = 128              ## datagrams in an inbox, half of ngRecvBudget
  inboxBytes = 256 * 1024       ## and their bytes: 128 of the usual size fit

type
  Inbox = object
    lock: Lock
    count: Atomic[int]          ## datagrams in `data`; written under `lock`
    used: int                   ## bytes of `data`
    wake: cint                  ## the loop's wakeup, -1: no loop to take anything
    data, spare: ptr UncheckedArray[byte]
      ## Made when first needed. `spare` is the loop's: it reads that one while the
      ## others fill `data`.
    left, at: int               ## datagrams still to read in `spare`, and where;
                                ## the loop's too

  Handover* = object
    key*: array[16, byte]       ## of the ids, see cidLoop in the shim
    loops*: int
    boxes: ptr UncheckedArray[Inbox]

  Head = object                 ## before each datagram and its peer's address
    len, peerLen: uint32

  Handed* = object
    ## Good until the next one, or the end of the loop over them.
    pkt*, peer*: ptr byte
    len*, peerLen*: int

proc randBytes(buf: pointer, n: cint): cint
  {.importc: "RAND_bytes", header: "<openssl/rand.h>".}

proc newHandover*(loops: int): ptr Handover =
  result = createShared(Handover)
  result.loops = loops
  doAssert randBytes(addr result.key, cint(sizeof(result.key))) == 1
  result.boxes = cast[ptr UncheckedArray[Inbox]](createShared(Inbox, loops))
  for i in 0 ..< loops:
    initLock result.boxes[i].lock
    result.boxes[i].wake = -1

proc free*(h: ptr Handover) =
  for i in 0 ..< h.loops:
    deinitLock h.boxes[i].lock
    if h.boxes[i].data != nil: deallocShared h.boxes[i].data
    if h.boxes[i].spare != nil: deallocShared h.boxes[i].spare
  deallocShared h.boxes
  deallocShared h

proc open*(h: ptr Handover, loop: int, wake: cint) =
  ## `loop` takes datagrams from now on; writing to `wake` wakes it.
  withLock h.boxes[loop].lock: h.boxes[loop].wake = wake

proc close*(h: ptr Handover, loop: int) =
  ## It takes no more. On its own thread.
  withLock h.boxes[loop].lock:
    h.boxes[loop].wake = -1
    h.boxes[loop].count.store(0, moRelaxed)
    h.boxes[loop].used = 0
  h.boxes[loop].left = 0

proc push*(h: ptr Handover, loop: int, pkt: pointer, len: int,
           peer: pointer, peerLen: int) =
  ## Give `loop` a datagram that came from `peer`, or drop it.
  let box = addr h.boxes[loop]
  let head = Head(len: uint32(len), peerLen: uint32(peerLen))
  let size = sizeof(Head) + peerLen + len
  withLock box.lock:
    let queued = box.count.load(moRelaxed)
    if box.wake < 0 or queued >= maxQueued or box.used + size > inboxBytes: return
    if box.data == nil:
      box.data = cast[ptr UncheckedArray[byte]](allocShared(inboxBytes))
    copyMem(addr box.data[box.used], addr head, sizeof(Head))
    copyMem(addr box.data[box.used + sizeof(Head)], peer, peerLen)
    if len > 0:
      copyMem(addr box.data[box.used + sizeof(Head) + peerLen], pkt, len)
    box.used += size
    box.count.store(queued + 1, moRelaxed)
    # Under the lock: once `close` has returned nobody writes to the descriptor.
    # The loop empties it before it looks here (drainWake, then h3Drive), so a
    # datagram it misses has woken it again.
    if queued == 0: wakeLoopFd(box.wake)

iterator take*(h: ptr Handover, loop: int): Handed =
  ## The datagrams waiting for `loop`, on its own thread. Those left at a `break`
  ## come first the next time.
  let box = addr h.boxes[loop]
  while box.left > 0 or box.count.load(moRelaxed) > 0:
    if box.left == 0:
      withLock box.lock:
        swap(box.data, box.spare)
        box.left = box.count.exchange(0, moRelaxed)
        box.used = 0
      box.at = 0
    var head: Head
    copyMem(addr head, addr box.spare[box.at], sizeof(Head))
    let peer = box.at + sizeof(Head)
    let pkt = peer + int(head.peerLen)
    box.at = pkt + int(head.len)
    dec box.left
    yield Handed(peer: addr box.spare[peer], peerLen: int(head.peerLen),
                 pkt: addr box.spare[pkt], len: int(head.len))
