## A live HLS origin with DVR: an ingest server for the publishers and an edge
## server for the viewers, in one process. See README.md.
##
##   hls                       serve
##   hls token STREAM SECONDS  print a playback token

import std/[atomics, monotimes, os, posix, strutils, times]
import vortex/asyncdispatch
import ./config, ./edge, ./ingest, ./publisher, ./store, ./tokens

const uploadGrace = 5         ## seconds for uploads under way at a stop

var sweeping: Atomic[bool]

proc sweeper() {.thread.} =
  while sweeping.load:
    for i in 0 ..< streamCount(): streamAt(i).sweep()
    submit Job(kind: Tick)
    sleep 100

proc serve() =
  # The signals are for the main thread. The mask is inherited, so it is set
  # before any other thread exists.
  var stops, before: Sigset
  discard sigemptyset(stops)
  discard sigaddset(stops, SIGTERM)
  discard sigaddset(stops, SIGINT)
  discard pthread_sigmask(SIG_BLOCK, stops, before)

  startPublisher()
  sweeping.store true
  var sweeps: Thread[void]
  createThread(sweeps, sweeper)
  let edge = startEdge()
  let ingest = startIngest()
  note "listening", "ingest=" & $conf.ingestPort, "edge=" & $conf.edgePort

  var sig: cint
  discard sigwait(stops, sig)
  note "stopping"
  let began = getMonoTime()
  draining.store true                       # /readyz fails, new PUTs are refused
  while inFlight.load > 0 and getMonoTime() - began < initDuration(seconds = uploadGrace):
    sleep 20
  submit Job(kind: Closing)                 # playlists still held back
  closeStore()                              # parked viewers: 503
  sweeping.store false
  joinThread sweeps
  ingest.close()                            # cuts what still uploads: discarded
  stopPublisher()
  edge.close()                              # downloads get shutdownGrace
  note "stopped", "after", $(getMonoTime() - began).inMilliseconds & " ms"

when isMainModule:
  useConfig loadConfig()
  if paramCount() == 0: serve()
  elif paramCount() == 3 and paramStr(1) == "token":
    echo playToken(conf.playSecret, paramStr(2), parseInt(paramStr(3)))
  else: quit "usage: hls [token STREAM SECONDS]"
