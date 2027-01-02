## Fuzz target: what the network does to HTTP/3, and what anyone may send to the port.
##
## The client's datagrams go through here, where the input has them dropped, doubled, held
## back, changed or sent from elsewhere. In between come any bytes, and first packets of
## clients that are never heard of again. The server must not send those more than three
## times what it got (RFC 9000 8.1), a client that lost little gets its answers, and at the
## end a new one is served.
include ./loopharness
include ./app
include ./h3harness

type
  Gate = ref object                 ## a UDP socket that stands for an address
    fd: SocketHandle
    inner: SocketHandle             ## the same towards a server with IPv6, or invalid
    port: int
    toServer, toClient: int         ## bytes
    reached, answered: bool         ## the client got something sent there, and then wrote
  Datagram = tuple[at: int, data: string, outward: bool, via: Gate]

var gates: seq[Gate]

proc newGate(): Gate =
  let was = udpPort
  result = Gate(fd: newUdp())
  result.inner = if dualStack: newUdp6(false) else: osInvalidSocket
  result.port = udpPort
  udpPort = was
  gates.add result

proc sendTo(g: Gate, port: int, data: string) =
  if g.inner != osInvalidSocket and port == udpPort:
    var to = Sockaddr_in6(sin6_family: TSa_Family(posix.AF_INET6),
                          sin6_port: posix.htons(uint16(port)), sin6_addr: in6addr_loopback)
    let p = if data.len > 0: unsafeAddr data[0] else: nil
    discard posix.sendto(g.inner, p, data.len, 0, cast[ptr SockAddr](addr to),
                         SockLen(sizeof(to)))
    return
  var to = Sockaddr_in(sin_family: TSa_Family(posix.AF_INET),
                       sin_port: posix.htons(uint16(port)))
  to.sin_addr.s_addr = posix.htonl(INADDR_LOOPBACK)
  let p = if data.len > 0: unsafeAddr data[0] else: nil
  discard posix.sendto(g.fd, p, data.len, 0, cast[ptr SockAddr](addr to),
                       SockLen(sizeof(to)))

proc receive(g: Gate, port: var int): string =
  ## "" when there is nothing.
  var buf {.noinit.}: array[4096, char]
  var at: Sockaddr_in
  var size = SockLen(sizeof(at))
  var n = posix.recvfrom(g.fd, addr buf[0], buf.len, 0, cast[ptr SockAddr](addr at), addr size)
  if n > 0: port = int(posix.ntohs(at.sin_port))
  elif g.inner != osInvalidSocket:                # nobody else knows its port
    n = posix.recv(g.inner, addr buf[0], buf.len, 0)
    port = udpPort
  if n <= 0: return
  result = newString(n)
  copyMem(addr result[0], addr buf[0], n)

fuzzMain:
  if input.len < 4: return
  var c = Cursor(data: input)
  let opts = c.nextByte
  seedRandom(uint64(opts) + 11)
  var config = quicConfig()
  if (opts and 1) != 0: config.maxConnections = 3
  newRun()
  let bothWays = (opts and 2) != 0             # disturb what the server sends as well
  # The clients behind the gates come with IPv6, and the last one with IPv4 all the same.
  dualStack = (opts and 4) != 0
  let idle = if (opts and 8) != 0: 10 else: 60 # so short that the server has to keep it alive
  gates.setLen 0

  var main, elsewhere, stranger: Gate
  var client, fresh: H3Raw
  var knocks: seq[H3Raw]
  var held: seq[Datagram]
  var first = ""                                  # datagrams of the client's, to send again
  var lost, clientPort = 0
  var ids: seq[int64]
  var freshId = -1'i64
  var started = false
  var calm = false                                # nothing is disturbed any more
  var calmAt = 0
  var leaving = 0                                 # the pass in which the others went
  var useElsewhere, moved = false

  proc deliver(d: Datagram) =
    if d.outward:
      # On whatever path its answer goes, it shows that the client is there (RFC 9000 8.2.3).
      for g in gates:
        if g.reached: g.answered = true
      d.via.toServer += d.data.len
      when defined(fuzzTrace):
        echo "pass ", passes, " gate ", gates.find(d.via), " sent ", d.data.len, " first ",
          d.data[0].ord, " answered ", d.via.answered
      d.via.sendTo(udpPort, d.data)
    elif clientPort != 0:
      d.via.reached = true
      main.sendTo(clientPort, d.data)

  proc disturb(data: string, outward: bool, at: Gate) =
    ## What becomes of one datagram of the client's or for it.
    let via = if outward and useElsewhere: elsewhere else: at
    var d: Datagram = (passes, data, outward, via)
    if calm or c.done or not outward and not bothWays:
      deliver d
      return
    case c.nextByte mod 16
    of 0: inc lost
    of 1:
      deliver d
      deliver d
    of 2, 3:                                      # late, so behind others
      d.at = passes + 1 + c.nextByte mod 40
      held.add d
    of 4:
      if outward:                                 # changed on the way
        inc lost
        for _ in 0 .. c.nextByte mod 3:
          let at = (c.nextByte * 256 + c.nextByte) mod d.data.len
          d.data[at] = char(c.nextByte)
      deliver d
    of 5:
      if outward:
        inc lost
        d.data.setLen 1 + c.nextByte * 5 mod d.data.len
      deliver d
    of 6:
      if outward: first = data
      deliver d
    else: deliver d

  proc noise() =
    ## From someone else.
    case c.nextByte mod 8
    of 0, 1:
      var data = c.nextBytes(c.nextByte)
      if c.chance(2) and data.len > 0: data.setLen 1200
      stranger.toServer += data.len
      stranger.sendTo(udpPort, data)
    of 2:                                         # a packet of some version
      var data = $char(0x80 or c.nextByte) & c.nextBytes(4) & "\x08" & c.nextBytes(8) & "\x08" &
                 c.nextBytes(8) & c.nextBytes(c.nextByte)
      data.setLen 1200
      stranger.toServer += data.len
      stranger.sendTo(udpPort, data)
    of 3:                                         # a first packet, and no more
      # One of them speaks another protocol and one says none, which fails the handshake.
      if knocks.len < 6:
        knocks.add h3Begin(stranger.port, alpn = [1, 1, 2, 0, 1, 2][knocks.len], idle = idle)
    of 4:
      if first.len > 0:                           # the client's own, from another address
        let g = if c.chance(2): stranger else: main
        g.toServer += first.len
        g.sendTo(udpPort, first)
    of 5:
      useElsewhere = not useElsewhere
      moved = true
    of 6:                                         # a request
      if started and ids.len < 20:
        let id = client.tryOpen()
        if id >= 0:
          ids.add id
          client.send(id, h3.headers(h3.request("GET", c.pick(["/ok", "/defer", "/stream11",
                                                               "/large"]))), true)
    else: fuzzNs += int64(c.nextByte) * 1_000_000

  proc drive() =
    client.poll(0)
    if fresh != nil: fresh.poll(0)
    for k in knocks: k.poll(0)
    var port = 0
    for g in [main, elsewhere, stranger]:
      while true:
        let data = g.receive(port)
        if data.len == 0: break
        if port == udpPort:
          g.toClient += data.len
          when defined(fuzzTrace):
            echo "pass ", passes, " gate ", gates.find(g), " got ", data.len, " sum ", g.toClient,
              " for ", g.toServer, " first ", data[0].ord, " answered ", g.answered, " ns ", fuzzNs
          if g != stranger: disturb(data, outward = false, g)
        elif g == main:
          clientPort = port
          disturb(data, outward = true, g)
        else:                                     # a knock: only the first time
          if g == stranger and passes < 100_000:
            g.toServer += data.len
            g.sendTo(udpPort, data)
    var i = 0
    while i < held.len:
      if held[i].at <= passes or calm:
        let d = held[i]
        held.delete i
        deliver d
      else: inc i
    # Also of the client, until it has answered and so shown that it is there.
    for g in [stranger, main, elsewhere]:
      doAssert g.answered or g.toClient <= 3 * g.toServer,
        "more than three times what an unknown address sent: " & $g.toClient & " for " &
        $g.toServer

  proc settled(): bool =
    for id in ids:
      if not client.ended(id) and client.resetCode(id) < 0: return false
    ids.len > 0

  atStop = proc () = drive()
  serve(config, app, bodyAsItComes, proc (): bool =
    if passes == 1:
      main = newGate()
      elsewhere = newGate()
      stranger = newGate()
      client = h3Begin(main.port, idle = idle)
      return true
    drive()
    if client.handshaked and not started:
      started = true
      client.control = client.openUni()
      client.send(client.control, "\0" & h3.frame(4, ""))
      let id = client.tryOpen()
      if id >= 0:
        ids.add id
        client.send(id, h3.headers(h3.request("GET", "/stream")), true)
    if not calm:
      if passes mod 4 == 0 and not c.done: noise()
      calm = c.done or passes > 3000
      if calm: calmAt = passes
      return true
    fuzzNs += 8_000_000                           # lost packets are sent again by time
    if fresh == nil and client.closed == -1 and not settled() and passes < calmAt + 2500:
      return true
    if fresh == nil:
      if (opts and 1) != 0:
        # Room for it under maxConnections: the others have to go first. They are not to
        # send their first packet again, which would take the place once more, and what
        # they have sent has to arrive before their time is over.
        if leaving == 0:
          for k in knocks: k.close()
          knocks.setLen 0
          leaving = passes
        if passes == leaving + 10: fuzzNs += 200_000_000_000
        if passes < leaving + 20: return true
      fresh = h3Begin(udpPort)
      calmAt = passes
      return true
    if fresh.handshaked and freshId < 0:
      fresh.control = fresh.openUni()
      fresh.send(fresh.control, "\0" & h3.frame(4, ""))
      freshId = fresh.tryOpen()
      fresh.send(freshId, h3.headers(h3.request("GET", "/ok")), true)
    passes < calmAt + 1500 and (freshId < 0 or not fresh.ended(freshId)), quic = true)

  doAssert freshId >= 0 and fresh.answer(freshId).body == "ok",
    "a new client is not served: closed " & $fresh.closed
  # Closed with H3_NO_ERROR: for too long nobody had anything to say, as the input moved the
  # clock on.
  let fair = lost <= 2 and not moved and (opts and 1) == 0 and client.closed != 0x100
  if fair:
    doAssert started, "no handshake, closed " & $client.closed
  for id in ids:
    let r = client.answer(id)
    let tag = r.fields.get("x-seq")
    if r.ended and tag.len > 0: doAssert r.body == answers[parseInt(tag)].body, "another body"
    if fair:
      doAssert r.ended, "an answer got lost, closed " & $client.closed
  for k in knocks: k.close()
  client.close()
  fresh.close()
  for g in gates:
    discard posix.close(cint(g.fd))
    if g.inner != osInvalidSocket: discard posix.close(cint(g.inner))
