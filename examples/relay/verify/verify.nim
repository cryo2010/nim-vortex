## verify <check>: see run.sh for the settings each takes.

import std/os
import ./[checks, common, swarm]

proc main() =
  try:
    case paramStr(1)
    of "functional": waitFor functional()
    of "idle": waitFor idle()
    of "swarm": waitFor swarm.swarm()
    of "publisher": waitFor publisher()
    of "report": report()
    of "stalled": waitFor stalled()
    of "slow": slow()
    of "crash": waitFor crash()
    of "drain": waitFor drain()
    else: quit "unknown check: " & paramStr(1), 2
  except CatchableError as e:
    say "FAILED " & paramStr(1) & ": " & $e.name & ": " & e.msg
    quit 1

main()
