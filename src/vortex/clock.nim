## The clocks of an event loop.
##
## With `-d:vortexFuzz`, which only the fuzz targets set (see fuzz/README.md), time stands
## still except for what the harness adds, and entropy.nim is not random either: the same
## input then always does the same.

when defined(vortexFuzz):
  var
    fuzzNs*: int64 = 1_000_000_000_000   ## the time now
    fuzzStep*: int64                     ## what each look at the clock adds
  proc monoNs*(): int64 {.gcsafe.} =
    {.cast(gcsafe).}:
      fuzzNs += fuzzStep
      fuzzNs
  proc wallSec*(): int64 = 1_800_000_000
else:
  import std/[monotimes, times]
  proc monoNs*(): int64 {.inline.} = getMonoTime().ticks
    ## CLOCK_MONOTONIC, or the like, in nanoseconds.
  proc wallSec*(): int64 {.inline.} = getTime().toUnix
