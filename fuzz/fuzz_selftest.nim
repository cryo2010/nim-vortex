## Not a target: planted bugs, to show that the runner reports a finding (fuzz/selftest.sh).
## CI fails if it does not.
include ./fuzzlib

let planted = getEnv("PLANTED")       # one of the others, which then is the only bug

fuzzMain:
  if planted.len > 0:
    if input != planted: return
    case planted
    of "HANG":
      while true: discard posix.usleep(1000)
    of "MEMORY":
      var hoard: seq[string]
      while true: hoard.add newString(64 * 1024 * 1024)
    of "FAST":                               # only in the build without sanitizers
      when defined(release): doAssert false, "planted"
    of "MEMSAFE":                            # for AddressSanitizer
      let p = cast[ptr UncheckedArray[char]](alloc(8))
      p[8 + input.len - 7] = 'x'
      echo p[8 + input.len - 7]
      dealloc p
    else: discard
  elif input.len >= 3 and input[0] == 'B' and input[1] == 'U' and input[2] == 'G':
    # libFuzzer alone would see neither of them.
    if input.len >= 4 and input[3] == '!':
      raise newException(IOError, "planted")
    let none: seq[int] = @[]
    doAssert none[input.len] == 0            # an IndexDefect
