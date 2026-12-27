## The registry's test program. `run.sh test` runs its commands in containers.

import ./common, ./layout, ./protocol, ./faults, ./crash

proc within(minutes: int, work: Future[void]) =
  waitFor work.wait(minutes.minutes)

proc main(args: seq[string]) =
  case args[0]
  of "layout": makeLayout(args[1], args[2])           # DIR multi|MIB
  of "compare": compareLayouts(args[1], args[2])      # ORIGINAL PULLED
  of "protocol": within(10, protocol())
  of "abandon": within(2, abandon(args[1]))
  of "crash": within(60, crashes(parseInt(args[1])))
  of "faults":
    for name in (if args.len > 1: args[1 .. ^1]
                 else: @["truncated", "same", "replaced", "vanished", "limits",
                         "expiry", "shutdown", "gc", "full"]):
      within(5, case name
        of "truncated": truncatedBody()
        of "same": sameBlob()
        of "replaced": replacedFile()
        of "vanished": vanished()
        of "limits": limits()
        of "expiry": expiry()
        of "shutdown": shutdown()
        of "gc": garbage()
        of "full": fullDisk()
        else: raise newException(ValueError, "no such check: " & name))
  else: raise newException(ValueError, "unknown command " & args[0])

try: main(commandLineParams())
except CatchableError as e:
  stderr.writeLine "FAILED: ", e.msg
  when not defined(release): stderr.writeLine e.getStackTrace
  quit(1)
