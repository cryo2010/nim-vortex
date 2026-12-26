## Compile-time guard on the values crossing into req.blocking: value data is
## allowed, a ref/ptr/closure (top-level or nested) is rejected, and a uniquely-
## owned reference may cross when wrapped in isolate(...).

import std/[unittest, net, lists, options, tables]
import std/httpclient except Response
import vortex

type
  Session = ref object
    id: int
  Cfg = object                 # pure value object
    limit: int
    name: string
  Wrap = object                # value object holding a ref
    s: Session
  Holder[T] = object           # generic ones: the ref is in a field of theirs
    item: ref T
  Caller[T] = object
    value: T
    call: proc () {.closure.}
  Callback = proc (n: int)     # a closure too: the default
  Plain = proc (n: int) {.nimcall.}
  Variant = object
    case named: bool
    of true: name: string
    of false: s: Session       # alone in its branch
  Pointer = object
    p: ptr int
  Keeper[T] = object           # may have a ptr: how a container is made
    value: T
    p: Pointer

proc valueH(req: Request, res: Response) {.gcsafe.} =
  let cfg = Cfg(limit: 5, name: "cfg")
  req.blocking(cfg):                       # value object -> copied to the worker
    res.send(Http200, cfg.name & ":" & $cfg.limit)

proc isoH(req: Request, res: Response) {.gcsafe.} =
  var s = isolate(Session(id: 42))         # uniquely-owned ref, proven isolated
  req.blocking(s):                         # allowed; `s` is a Session in the block
    res.send(Http200, "id=" & $s.id)

var app = newVortex()
app.get("/value", valueH)
app.get("/iso", isoH)
let srv = app.start(0, config = initVortexConfig(numThreads = 1))
let base = "http://127.0.0.1:" & $srv.port

template crosses(x: untyped): bool =
  let blocked = compiles(
    (proc (req: Request, res: Response) {.gcsafe.} =
      var v: typeof(x)
      req.blocking(v): res.send(Http200)))
  let posted = compiles(srv.loops[0].post(x,
    proc (d: typeof(x)) {.nimcall, gcsafe.} = discard))
  check blocked == posted
  blocked

suite "req.blocking value guard":
  test "value object crosses and is usable":
    var c = newHttpClient(); defer: c.close()
    check c.getContent(base & "/value") == "cfg:5"

  test "isolate() lets a uniquely-owned ref cross, extracted to the plain type":
    var c = newHttpClient(); defer: c.close()
    check c.getContent(base & "/iso") == "id=42"

  test "a bare ref argument is rejected at compile time":
    check not compiles(
      (proc (req: Request, res: Response) {.gcsafe.} =
        let s = Session(id: 1)
        req.blocking(s):
          res.send(Http200, $s.id)))

  test "a value object with a ref field is rejected at compile time":
    check not compiles(
      (proc (req: Request, res: Response) {.gcsafe.} =
        let w = Wrap(s: Session(id: 1))
        req.blocking(w):
          res.send(Http200, $w.s.id)))

  test "a plain value object still compiles":
    check compiles(
      (proc (req: Request, res: Response) {.gcsafe.} =
        let cfg = Cfg(limit: 1, name: "x")
        req.blocking(cfg):
          res.send(Http200, cfg.name)))

  test "a generic object with a ref or a closure in it is rejected, by loop.post too":
    check not crosses(Holder[int]())
    check not crosses(Caller[int]())
    check not crosses(initDoublyLinkedList[int]())
    check not crosses((Keeper[int](), Pointer()))
    check crosses(Keeper[int]())
    check crosses(some("text"))
    check crosses({"a": @[1, 2]}.toTable)

  test "a closure type without a pragma, and a ref alone in its branch":
    check not crosses(default(Callback))
    check not crosses(default(iterator (): int))
    check not crosses(Variant(named: true))
    check crosses(default(Plain))

  test "a ref in a type that shares its name with a plain one":
    let plain = block:
      type Item = object
        n: int
      Item()
    let holds = block:
      type Item = object
        n: ref int
      Item()
    check crosses(plain)
    check not crosses((plain, holds))

srv.close()
echo "blocking guard ok"
