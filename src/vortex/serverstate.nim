## What there is once per server start beyond `ServerShared`, in the same memory
## and, like that, never freed: every handle finds it, on any thread, at any time.

import std/[atomics, os]
import ./connection, ./settings

type ServerState = object
  shared: ServerShared            ## first: a ptr to this is a ptr to the whole
  forwardedHeaders: ForwardedHeaders
  closer: Atomic[int]             ## the thread that takes it down, see claimTeardown
  over: Atomic[bool]              ## it is done
  tlsUsers: Atomic[int]           ## see useTls
  tlsGone: Atomic[bool]

static: doAssert offsetOf(ServerState, shared) == 0

proc newServerShared*(config: VortexConfig): ptr ServerShared =
  ## The only way a server may get one, or `state` reads past its end.
  let s = createShared(ServerState)
  s.forwardedHeaders = config.forwardedHeaders
  addr s.shared

proc state(shared: ptr ServerShared): ptr ServerState =
  cast[ptr ServerState](shared)

proc forwardedHeaders*(shared: ptr ServerShared): ForwardedHeaders =
  shared.state.forwardedHeaders

proc claimTeardown*(shared: ptr ServerShared): bool =
  ## True for the one thread that is to take the server down. For any other,
  ## `awaitTeardown` returns when that is done.
  var none = 0
  shared.state.closer.compareExchange(none, getThreadId())

proc teardownOver*(shared: ptr ServerShared) =
  shared.state.over.store(true, moRelease)

proc awaitTeardown*(shared: ptr ServerShared) =
  ## Not on the thread that is at it, which a signal handler (`setControlCHook`)
  ## may have interrupted.
  while not shared.state.over.load(moAcquire) and
      shared.state.closer.load != getThreadId(): sleep(1)

var tlsHeld {.threadvar.}: int

proc holdsTls*(): bool = tlsHeld > 0
  ## Is this thread between `useTls` and `doneWithTls`? In a signal handler, then.

when defined(vortexTestTlsStep):
  var tlsStep*: proc () {.nimcall, gcsafe.} = proc () {.nimcall, gcsafe.} = discard
    ## Set by test_shutdown_threads.nim, for a signal at the worst moment.
else:
  template tlsStep() = discard

proc doneWithTls*(shared: ptr ServerShared) =
  discard shared.state.tlsUsers.fetchSub(1)
  tlsStep()
  dec tlsHeld

proc useTls*(shared: ptr ServerShared): bool =
  ## Enter code that uses the server's TLS config. False once that is, or is about
  ## to be, freed. Never waits. Pair a true one with `doneWithTls`.
  ##
  ## `tlsHeld` goes up first and down last: a signal handler that closes the server can
  ## come between any two steps, and would wait for ever for a user below itself.
  inc tlsHeld
  discard shared.state.tlsUsers.fetchAdd(1)
  tlsStep()
  result = not shared.state.tlsGone.load
  if not result: shared.doneWithTls()

proc endTls*(shared: ptr ServerShared, wait: bool) =
  ## Let nobody in any more, and with `wait` see the last one out: a reload that is
  ## under way completes first. Whoever that is waits for none of the server's
  ## threads, so this ends.
  shared.state.tlsGone.store(true)
  while wait and shared.state.tlsUsers.load != 0: sleep(1)
