## The peer address of a connection is its own, whatever other loops accept at the
## same time: libc's inet_ntoa has one buffer for all threads on macOS and musl.
import std/[atomics, posix, unittest]
import vortex/eventloop

const rounds = 200_000

var wrong, ready: Atomic[int]

proc ipv4(ip: cstring): Sockaddr_storage =
  let sa = cast[ptr Sockaddr_in](addr result)
  sa.sin_family = TSa_Family(AF_INET)
  doAssert inet_pton(AF_INET, ip, addr sa.sin_addr) == 1

proc format(ip: string) {.thread.} =
  var sa = ipv4(ip.cstring)
  ready.atomicInc
  while ready.load < 2: discard
  for _ in 0 ..< rounds:
    if peerIp(cast[ptr SockAddr](addr sa)) != ip: wrong.atomicInc

suite "peer address":
  test "two threads never see each other's":
    var a, b: Thread[string]
    createThread(a, format, "10.11.12.13")
    createThread(b, format, "203.0.113.254")
    joinThreads(a, b)
    check wrong.load == 0

  test "IPv6, and an address family without an IP":
    var six: Sockaddr_storage
    let s6 = cast[ptr Sockaddr_in6](addr six)
    s6.sin6_family = TSa_Family(AF_INET6)
    check inet_pton(AF_INET6, "2001:db8::7", addr s6.sin6_addr) == 1
    check peerIp(cast[ptr SockAddr](addr six)) == "2001:db8::7"
    var none: Sockaddr_storage
    check peerIp(cast[ptr SockAddr](addr none)) == ""
