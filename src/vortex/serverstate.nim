## Who takes a server down, once, and who still uses its TLS config meanwhile: what
## `ServerShared` holds for that.

import std/[atomics, os]
import ./connection

proc claimTeardown*(shared: ptr ServerShared): bool =
  ## True for the one thread that is to take the server down. For any other,
  ## `awaitTeardown` returns when that is done.
  var none = 0
  shared.closer.compareExchange(none, getThreadId())

proc teardownOver*(shared: ptr ServerShared) =
  shared.closed.store(true, moRelease)

proc awaitTeardown*(shared: ptr ServerShared) =
  ## Not on the thread that is at it, which a signal handler (`setControlCHook`)
  ## may have interrupted.
  while not shared.closed.load(moAcquire) and
      shared.closer.load != getThreadId(): sleep(1)

var tlsHeld {.threadvar.}: int

proc holdsTls*(): bool = tlsHeld > 0
  ## Is this thread between `useTls` and `doneWithTls`? In a signal handler, then.

when defined(vortexTestTlsStep):
  var tlsStep*: proc () {.nimcall, gcsafe.} = proc () {.nimcall, gcsafe.} = discard
    ## Set by test_shutdown_threads.nim, for a signal at the worst moment.
else:
  template tlsStep() = discard

proc doneWithTls*(shared: ptr ServerShared) =
  discard shared.tlsUsers.fetchSub(1)
  tlsStep()
  dec tlsHeld

proc useTls*(shared: ptr ServerShared): bool =
  ## Enter code that uses the server's TLS config. False once that is, or is about
  ## to be, freed. Never waits. Pair a true one with `doneWithTls`.
  ##
  ## `tlsHeld` goes up first and down last: a signal handler that closes the server can
  ## come between any two steps, and would wait for ever for a user below itself.
  inc tlsHeld
  discard shared.tlsUsers.fetchAdd(1)
  tlsStep()
  result = not shared.tlsGone.load
  if not result: shared.doneWithTls()

proc endTls*(shared: ptr ServerShared, wait: bool) =
  ## Let nobody in any more, and with `wait` see the last one out: a reload that is
  ## under way completes first. Whoever that is waits for none of the server's
  ## threads, so this ends.
  shared.tlsGone.store(true)
  while wait and shared.tlsUsers.load != 0: sleep(1)
