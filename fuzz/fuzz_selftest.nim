## Not a target: planted bugs, to show that the runner reports a finding (fuzz/selftest.sh).
## CI fails if it does not.
include ./fuzzlib

fuzzMain:
  if input.len >= 3 and input[0] == 'B' and input[1] == 'U' and input[2] == 'G':
    # libFuzzer alone would see neither of them.
    if input.len >= 4 and input[3] == '!':
      raise newException(IOError, "planted")
    let none: seq[int] = @[]
    doAssert none[input.len] == 0            # an IndexDefect
