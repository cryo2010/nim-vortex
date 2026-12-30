## The inboxes through which event loops pass each other QUIC datagrams (#472).

import std/[unittest, atomics, posix, strutils]
import vortex/connection

when not defined(plainHttp):
  import vortex/http3/handover

  proc put(h: ptr Handover, loop: int, pkt: string, peer = "peer") =
    h.push(loop, pkt.cstring, pkt.len, peer.cstring, peer.len)

  proc text(p: ptr byte, n: int): string =
    result = newString(n)
    if n > 0: copyMem(addr result[0], p, n)

  proc taken(h: ptr Handover, loop: int): seq[(string, string)] =
    for d in h.take(loop): result.add (text(d.pkt, d.len), text(d.peer, d.peerLen))

  proc woken(ob: ptr Outbox): bool =
    var p = TPollfd(fd: ob.wakeRead, events: POLLIN)
    result = poll(addr p, 1, 0) == 1
    drainWake(ob)

  suite "datagrams passed between loops":
    setup:
      let h = newHandover(2)
      let ob = newOutbox()
      h.open(1, ob.wakeWrite)
    teardown:
      h.free()
      freeOutbox ob

    test "arrive whole, in order, and wake the loop once":
      h.put(1, "first", "from A")
      check ob.woken
      h.put(1, "")
      h.put(1, "x".repeat(65527), "from B")
      check not ob.woken
      check h.taken(1) == @[("first", "from A"), ("", "peer"),
                           ("x".repeat(65527), "from B")]
      check h.taken(1).len == 0
      h.put(1, "again")
      check ob.woken
      check h.taken(1) == @[("again", "peer")]

    test "wait for the next time where the loop stops":
      for i in 0 ..< 3: h.put(1, $i)
      for d in h.take(1): break
      h.put(1, "3")
      for d in h.take(1): break
      check h.taken(1) == @[("2", "peer"), ("3", "peer")]
      h.put(1, "4")
      h.put(1, "5")
      for d in h.take(1): break
      h.close(1)
      check h.taken(1).len == 0

    test "are dropped past what an inbox holds":
      for i in 0 ..< 3 * maxQueued: h.put(1, $i)
      let got = h.taken(1)
      check got.len == maxQueued
      check got[^1][0] == $(maxQueued - 1)
      for i in 0 ..< 10: h.put(1, "x".repeat(65000))
      check h.taken(1).len in 3 .. 4            # 256 KiB

    test "are dropped for a loop that has not started or is gone":
      h.put(0, "nobody")
      check h.taken(0).len == 0
      h.put(1, "late")
      h.close(1)
      h.put(1, "later")
      drainWake(ob)
      check h.taken(1).len == 0
      check not ob.woken

    test "from several threads while the loop takes them":
      type Arg = tuple[h: ptr Handover, left: ptr Atomic[int]]
      var left: Atomic[int]
      left.store 3
      proc sender(a: Arg) {.thread.} =
        for i in 0 ..< 20_000: a.h.put(1, "0123456789")
        discard a.left[].fetchSub(1)
      var threads: array[3, Thread[Arg]]
      for t in threads.mitems: createThread(t, sender, (h, addr left))
      var got, bad = 0
      while left.load > 0:
        for (pkt, peer) in h.taken(1):
          inc got
          if pkt != "0123456789" or peer != "peer": inc bad
      joinThreads(threads)
      check got > 0
      check bad == 0
