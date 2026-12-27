## Unit tests of the parts that need no server.

import std/[json, monotimes, net, strutils, times, unittest]
import ../src/[eventlog, hub, payload, resp, tokens]
import ../verify/chain

const secret = repeat('k', 32)

suite "tokens":
  let g = Grant(scope: Subscribe, channel: "news", member: "ann", expires: 1000)
  let t = issue(secret, g)

  test "a grant comes back as issued":
    let r = check(secret, t, Subscribe, "news", now = 999)
    check r.verdict == Accepted
    check r.grant == g

  test "wrong uses are told apart":
    check check(secret, "", Subscribe, "news", 0).verdict == Missing
    check check(secret, t, Subscribe, "news", 1000).verdict == Expired
    check check(secret, t, Publish, "news", 0).verdict == WrongScope
    check check(secret, t, Subscribe, "new", 0).verdict == WrongChannel

  test "no byte can be changed":
    for i in 0 ..< t.len:
      var u = t
      u[i] = if u[i] == 'a': 'b' else: 'a'
      check check(secret, u, Subscribe, "news", 0).verdict == Invalid
    check check(secret, t & "0", Subscribe, "news", 0).verdict == Invalid
    check check(secret, t[0 ..< ^1], Subscribe, "news", 0).verdict == Invalid
    check check(repeat('l', 32), t, Subscribe, "news", 0).verdict == Invalid
    for u in [".", "....", "a.b.c.d.e", repeat('.', 300)]:
      check check(secret, u, Subscribe, "news", 0).verdict == Invalid

  test "names":
    check validName("a-B_9")
    for s in ["", "a b", "a.b", "a/b", "a\n", repeat('a', 65)]: check not validName(s)

suite "event ids":
  test "order is numeric":
    check parseEventId("9-0") < parseEventId("10-0")
    check parseEventId("5-9") < parseEventId("5-10")
    check not (parseEventId("5-1") < parseEventId("5-1"))
    check parseEventId("5-1") <= parseEventId("5-1")

  test "only ids are accepted":
    check $parseEventId("1766700000000-12") == "1766700000000-12"
    for s in ["", "5", "-5", "5-", "a-1", "1-1-1", "1 -1", "99999999999999999999-0"]:
      expect ValueError: discard parseEventId(s)

suite "wire formats":
  test "encoded as documented":
    let id = parseEventId("5-1")
    check sseFrame(id, "tick", "{}") == "id: 5-1\nevent: tick\ndata: {}\n\n"
    check sseFrame(id, "", "1") == "id: 5-1\ndata: 1\n\n"
    check wsText(id, "", "[1]") == """{"id":"5-1","event":"message","data":[1]}"""

  test "RESP command":
    check encode(["SET", "k", "a\r\nb"]) == "*3\r\n$3\r\nSET\r\n$1\r\nk\r\n$4\r\na\r\nb\r\n"

  test "RESP replies":
    # Over a socket, in one piece and byte by byte.
    var listener = newSocket()
    listener.setSockOpt(OptReuseAddr, true)
    listener.bindAddr(Port(0), "127.0.0.1")
    listener.listen()
    let port = listener.getLocalAddr()[1].int
    proc answer(bytes: string, piecewise: bool): Resp =
      var serverSide: Socket
      var r: Redis
      # The PING of `connect` is answered from the socket's backlog.
      var t: Thread[tuple[l: ptr Socket, s: ptr Socket, bytes: string, piecewise: bool]]
      proc serve(a: tuple[l: ptr Socket, s: ptr Socket, bytes: string,
                          piecewise: bool]) {.thread.} =
        {.cast(gcsafe).}:
          a.l[].accept(a.s[])
          a.s[].send("+PONG\r\n")
          discard a.s[].recv(14 + 14, timeout = 5000)
          if a.piecewise:
            for c in a.bytes: a.s[].send($c)
          else: a.s[].send(a.bytes)
          a.s[].close()
      createThread(t, serve, (addr listener, addr serverSide, bytes, piecewise))
      try:
        r.connect("127.0.0.1", port, "")
        result = r.call("PING")
      finally:
        r.close()
        joinThread(t)
    for piecewise in [false, true]:
      check answer("$4\r\na\r\nb\r\n", piecewise).str == "a\r\nb"
      check answer("$-1\r\n", piecewise).kind == rNil
      check answer(":-7\r\n", piecewise).num == -7
      let r = answer("*3\r\n$0\r\n\r\n*0\r\n*-1\r\n", piecewise)
      check r.items.len == 3 and r.items[0].kind == rBulk and r.items[2].kind == rNil
      # The first error reply is the answer; a broken one ends the connection.
      expect RedisReplyError: discard answer("-ERR no\r\n", piecewise)
      for bad in ["\n", "\r\n", "$x\r\n", "$-2\r\n", "$5\r\nab", "?\r\n", "$3\r\nabcde",
                  "*9223372036854775807\r\n", "$9223372036854775807\r\n",
                  "*1\r\n".repeat(100_000)]:
        expect RedisError: discard answer(bad, piecewise and bad.len < 100)
    listener.close()

  test "a name server that does not answer holds a connection up briefly":
    # This is the one that run.sh gives the container. Docker asks it for names that are
    # not on the network, such as that of a stopped container.
    var silent = newSocket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)
    silent.bindAddr(Port(53), "127.0.0.53")
    var r: Redis
    let began = getMonoTime()
    expect RedisError: r.connect("nowhere", 6379, "")
    let ms = (getMonoTime() - began).inMilliseconds
    silent.close()
    check ms >= 900                       # or it was not asked, and nothing is shown
    check ms < 3500                       # two questions, a second each

suite "payloads":
  proc of1(text: string): string = payload(parseJson(text))

  test "what clients can parse passes":
    for s in ["1", "-0", "1.5", "true", "null", "\"a\\\"b\\\\\"", "[{\"a-b\":[]},\"-\"]",
              "123456789012345678901234567890", "\"\\n\\u0000\"", "\"\xF0\x9F\x98\x80 \xC3\xA9\"",
              "\"\xED\x9F\xBF\xEE\x80\x80\xF4\x8F\xBF\xBF\""]:
      check parseJson(of1(s)) == parseJson(s)
    check of1("1e30").parseFloat == 1e30
    check '\n' notin of1("[1,\n\"\\n\"]")

  test "what they cannot does not":
    for s in ["-", "[1e999]", "{\"a\":-}", "1e99999999999999999999", "\"\xFF\"",
              "\"\\udc00x\"", "\"\xE0\x80\xAF\"", "\"\xED\xA0\x80\"",
              "\"\xF4\x90\x80\x80\"", "\"\xF0\x80\x80\x80\"", "\"\xF5\x80\x80\x80\"",
              "{\"\xC3\":1}"]:
      expect ValueError: discard of1(s)

suite "chain":
  proc three(): seq[string] =
    var l: Link
    for i in 1 .. 3: result.add l.extend(0, $i, "pad")

  test "a complete chain":
    var c = newSeq[Link](1)
    for i, d in three(): check c.follow(d) == ("", $(i + 1))
    check c[0].n == 3

  test "lost, repeated, swapped and altered events are noticed":
    let e = three()
    for bad in [@[e[0], e[2]], @[e[0], e[0]], @[e[1]],
                @[e[0], e[1].replace("pad", "pax")], @[e[0].replace("\"0", "\"1")]]:
      var c = newSeq[Link](2)
      var error = ""
      for d in bad: error = c.follow(d).error
      check error.len > 0
