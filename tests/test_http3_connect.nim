## Unit tests for the HTTP/3 (RFC 9220) Extended CONNECT header classifier, and for
## how a request ends that no client here can send: the HTTP/3 engine's callbacks
## are called on a connection without one. The QUIC round trip is covered by the
## aioquic conformance harness (conformance/h3websocket). Excluded from the zero-dependency plainHttp build
## (the h3 codec is not compiled there).

import std/unittest

when not defined(plainHttp):
  include vortex/http3/ngtcp2/backend

  suite "HTTP/3 Extended CONNECT classification (RFC 9220)":
    test "a normal request is classified as a request":
      check classifyH3Headers(
        [(":method", "GET"), (":scheme", "https"), (":path", "/"),
         (":authority", "example.com")]) == h3hRequest

    test "an https request needs an authority (:authority or Host)":
      check classifyH3Headers(
        [(":method", "GET"), (":scheme", "https"), (":path", "/")]) == h3hInvalid
      check classifyH3Headers(
        [(":method", "GET"), (":scheme", "https"), (":path", "/"),
         ("host", "example.com")]) == h3hRequest

    test "a duplicated pseudo-header is invalid":
      check classifyH3Headers(
        [(":method", "GET"), (":method", "POST"), (":scheme", "https"),
         (":path", "/"), (":authority", "x")]) == h3hInvalid

    test "Extended CONNECT websocket with authority is a websocket":
      check classifyH3Headers(
        [(":method", "CONNECT"), (":protocol", "websocket"),
         (":scheme", "https"), (":path", "/chat"),
         (":authority", "example.com")]) == h3hWebSocket

    test "websocket connect without authority is invalid":
      check classifyH3Headers(
        [(":method", "CONNECT"), (":protocol", "websocket"),
         (":scheme", "https"), (":path", "/chat")]) == h3hInvalid

    test "websocket connect without path is invalid":
      check classifyH3Headers(
        [(":method", "CONNECT"), (":protocol", "websocket"),
         (":scheme", "https"), (":authority", "example.com")]) == h3hInvalid

    test "connect for another protocol is well-formed, for a 501 (#488)":
      for (path, kind) in {"/": h3hProtocol, "": h3hInvalid}:
        check classifyH3Headers(
          [(":method", "CONNECT"), (":protocol", "connect-udp"),
           (":scheme", "https"), (":path", path),
           (":authority", "example.com")]) == kind

    test ":protocol on a non-CONNECT method is invalid":
      check classifyH3Headers(
        [(":method", "GET"), (":protocol", "websocket"),
         (":scheme", "https"), (":path", "/")]) == h3hInvalid

    test "plain CONNECT (no scheme/path) is invalid":
      check classifyH3Headers(
        [(":method", "CONNECT"), (":authority", "example.com")]) == h3hInvalid

    test "CONNECT carrying :scheme/:path is invalid (RFC 9113 8.5, #240.5)":
      # The shape 8.5 forbids. It used to satisfy the generic :scheme/:path
      # checks and dispatch as an ordinary request.
      check classifyH3Headers(
        [(":method", "CONNECT"), (":scheme", "https"), (":path", "/"),
         (":authority", "example.com")]) == h3hInvalid

    test "an unknown method is invalid, never a silent GET (#240.4)":
      check classifyH3Headers(
        [(":method", "PURGE"), (":scheme", "https"), (":path", "/"),
         (":authority", "x")]) == h3hInvalid
      check classifyH3Headers(
        [(":method", "GET X"), (":scheme", "https"), (":path", "/"),
         (":authority", "x")]) == h3hInvalid

    test "a field value starting or ending with SP/HTAB is invalid (#240.7)":
      check classifyH3Headers(
        [(":method", "GET"), (":scheme", "https"), (":path", "/"),
         (":authority", "x"), ("x-ws", " v")]) == h3hInvalid
      check classifyH3Headers(
        [(":method", "GET"), (":scheme", "https"), (":path", "/"),
         (":authority", "x"), ("x-ws", "v\t")]) == h3hInvalid

    test "a pseudo-header after a regular header is invalid":
      check classifyH3Headers(
        [(":method", "GET"), ("x-foo", "bar"), (":path", "/")]) == h3hInvalid

    test "an uppercase header name is invalid":
      check classifyH3Headers(
        [(":method", "GET"), (":scheme", "https"), (":path", "/"),
         ("X-Foo", "bar")]) == h3hInvalid

    test "NUL/CR/LF in a field value is invalid (shared with h2, RFC 9114 4.1.2)":
      check classifyH3Headers(
        [(":method", "GET"), (":scheme", "https"), (":path", "/"),
         (":authority", "x"), ("x-bad", "a\x00b")]) == h3hInvalid
      check classifyH3Headers(
        [(":method", "GET"), (":scheme", "https"), (":path", "/"),
         (":authority", "x"), ("x-bad", "a\r\nb")]) == h3hInvalid

    test "a separator in a field name is invalid (shared token rules)":
      check classifyH3Headers(
        [(":method", "GET"), (":scheme", "https"), (":path", "/"),
         (":authority", "x"), ("x(bad)", "v")]) == h3hInvalid

    test "an unknown websocket subprotocol still classifies (negotiation later)":
      check classifyH3Headers(
        [(":method", "CONNECT"), (":protocol", "websocket"),
         (":scheme", "https"), (":path", "/"), (":authority", "x"),
         ("sec-websocket-protocol", "chat")]) == h3hWebSocket

  type
    Ends = object
      conn: H3Conn
    EndsRef = ref Ends

  proc `=destroy`(e: Ends) =
    ## Ends its own request.
    if e.conn != nil: dropStream(e.conn, 0, RequestOutcome.Aborted)
    `=destroy`(e.conn)

  proc setSink(conn: H3Conn) =
    let e = EndsRef(conn: conn)
    h3SetOnBody(conn, 0, proc (d: openArray[char], last: bool) {.gcsafe.} =
      discard e != nil)

  type
    Bomb = object
      armed: bool
    BombRef = ref Bomb

  proc `=destroy`(b: Bomb) =
    if b.armed:
      let none = newSeq[int](1)
      {.cast(raises: []).}: discard none[none.len + 2]

  proc setBombs(st: ptr H3Stream) =
    ## Callbacks whose captures raise when they are freed.
    let (a, b) = (BombRef(armed: true), BombRef(armed: true))
    proc sink(b: BombRef): BodyCb =
      result = proc (d: openArray[char], last: bool) {.gcsafe.} = discard b.armed
    proc drain(b: BombRef): RespDrain =
      RespDrain(app: proc (core: ptr LoopCore, fd: int32,
                           gen, stream: uint32) {.gcsafe.} = discard b.armed)
    st.rs.onBodyCb = sink(a)
    st.rs.onRespDrain = drain(b)

  proc raising(core: ptr LoopCore): BodyCb =
    ## Reports its own error, as `attachSink` does, and its capture raises too.
    let b = BombRef(armed: true)
    result = proc (d: openArray[char], last: bool) {.gcsafe.} =
      try: raise newException(ValueError, $b.armed)
      except ValueError as e:
        core.reportError(RequestInfo(), e)
        raise

  suite "how HTTP/3 requests end":
    var core: LoopCore
    core.config.maxWsMessage = 1000
    var conn = H3Conn(core: addr core)
    core.h3slots.setLen 1

    proc request(): ptr H3Stream =
      conn.streams[0] = H3Stream(headersDone: true, dispatched: true,
                                 contentLength: -1, respDeclaredLen: -1)
      addr conn.streams[0]

    test "a WebSocket is told of its reset, accepted or not":
      for how in ["too much data", "bad trailers", "bad trailers, accepted"]:
        checkpoint how
        var drains, closes = 0
        let st = request()
        st.isWsConnect = true
        st.rs.onRespDrain = RespDrain(app: proc (core: ptr LoopCore, fd: int32,
          gen, stream: uint32) {.gcsafe.} = inc drains)
        if how == "bad trailers, accepted":
          st.ws = WsConn(onClose: proc (ws: WebSocket, code: uint16,
                                        reason: string) {.gcsafe.} = inc closes)
        if how.startsWith("bad trailers"):
          var h = VqHeader(name: ":path", name_len: 5, value: "/", value_len: 1)
          cbHeaders(nil, cast[pointer](conn), 0, addr h, 1)
        else:
          var data: array[4096, uint8]
          cbBody(nil, cast[pointer](conn), 0, addr data[0], csize_t(data.len))
        check conn.streams.len == 0
        check drains == 1
        check closes == (if how == "bad trailers, accepted": 1 else: 0)

    test "a replaced sink whose destructor ends the request":
      request().rs.reqStreaming = true
      var ends = 0
      setSink(conn)
      h3SetOnBody(conn, 0, proc (d: openArray[char], last: bool) {.gcsafe.} =
        if last: inc ends)
      check ends == 1
      check conn.streams.len == 0

    test "a Defect in the destructor of a capture stays with its callback":
      let st = request()
      st.setBombs()
      deliverBody(conn, 0, last = true)      # a whole upload
      check st.rs.onBodyCb == nil
      rejectStream(conn, 0, 0)
      check st.rs.onRespDrain == nil
      reset conn

    test "and does not make the callback's own error be reported again":
      conn = H3Conn(core: addr core)
      core.threadId = getThreadId()
      var errors = 0
      let hook: ErrorHook = proc (info: RequestInfo, e: ref Exception) {.gcsafe.} =
        inc errors
      core.config.onError = cast[RawClosure](hook)
      request().rs.onBodyCb = raising(addr core)
      try: deliverBody(conn, 0, last = true)
      except ValueError as e: reportError(addr core, RequestInfo(), e)
      check errors == 2
      reset core.config.onError

else:
  echo "SKIP: plainHttp build has no HTTP/3"
