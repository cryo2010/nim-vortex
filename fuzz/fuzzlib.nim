## Shared glue for the fuzz targets, with two build modes:
##
## - standalone (default): a portable driver that replays input files (or directories of
##   them, or stdin) through the target. Builds with any C compiler, runs in PR CI, and
##   pairs with ASan/UBSan.
## - libFuzzer (`-d:libfuzzer`): exports LLVMFuzzerTestOneInput for coverage-guided
##   fuzzing (Linux, where clang ships the runtime).
##
## Each target `include`s this and calls `fuzzMain:` with a body that uses the injected
## `input` string. The body has to catch what vortex documents for malformed input, by
## type. Anything else that escapes is a finding: a Defect, a sanitizer report, a hang, and
## an exception of another type too.
##
## nim-navi has the same file in tests/fuzz.

import std/os
from std/posix import nil

type Cursor* = object
  ## Reads the fuzz input as a script.
  data*: string
  pos*: int

proc done*(c: Cursor): bool = c.pos >= c.data.len

proc nextByte*(c: var Cursor): int =
  ## Next input byte, or 0 once exhausted, so that even a short input makes a complete
  ## sequence (libFuzzer grows it to reach new structure).
  if c.pos < c.data.len:
    result = int(uint8(c.data[c.pos])); inc c.pos

proc chance*(c: var Cursor, oneIn: int): bool = (c.nextByte mod oneIn) == 0

proc nextBytes*(c: var Cursor, n: int): string =
  ## The next `n` input bytes, or as many as are left.
  let n = min(n, c.data.len - c.pos)
  result = c.data.substr(c.pos, c.pos + n - 1)
  c.pos += n

proc pick*[T](c: var Cursor, options: openArray[T]): T =
  options[c.nextByte mod options.len]

proc sliceLen(seed: var uint32): int =
  ## Mostly a few bytes, sometimes many: a bug at a split needs the cut in the right place.
  seed = seed * 1664525'u32 + 1013904223'u32
  let r = int(seed shr 16)
  case r and 3
  of 0: 1
  of 1: 1 + (r shr 2) mod 4
  of 2: 1 + (r shr 2) mod 32
  else: 1 + (r shr 2) mod 4096

iterator slices*(data: string, seed: int): string =
  ## `data` in pieces, whose sizes follow from `seed`.
  var state = uint32(seed) + 1
  var i = 0
  while i < data.len:
    let n = min(sliceLen(state), data.len - i)
    yield data.substr(i, i + n - 1)
    i += n

proc splitSeed*(data: string): int =
  ## A seed for `slices` that depends on all of the input, so that every mutation of it
  ## cuts elsewhere, without taking bytes from the format under test.
  var h = 2166136261'u32
  for c in data: h = (h xor uint32(uint8(c))) * 16777619'u32
  int(h and 0x7fffffff'u32)

template fuzzMain*(body: untyped) =
  proc runBody(fuzzInput: string) =
    let input {.inject, used.} = fuzzInput
    body

  proc runOne(fuzzInput: string) =
    # libFuzzer does not notice an escaping CatchableError: it unwinds silently across the
    # C callback. A failed doAssert ends the process.
    try: runBody(fuzzInput)
    except CatchableError as e:
      doAssert false, "undocumented " & $e.name & ": " & e.msg & "\n" & e.getStackTrace

  when defined(libfuzzer):
    proc NimMain() {.importc.}

    proc fuzzInitialize(argc: ptr cint, argv: ptr ptr ptr cchar): cint
        {.exportc: "LLVMFuzzerInitialize", cdecl, used.} =
      NimMain()  # libFuzzer owns main; initialise Nim's runtime here
      0

    proc fuzzTestOneInput(data: ptr UncheckedArray[byte], len: csize_t): cint
        {.exportc: "LLVMFuzzerTestOneInput", cdecl, used.} =
      var s = newString(len.int)
      if len > 0:
        copyMem(addr s[0], data, len.int)
      runOne(s)
      0
  else:
    proc main =
      var runs = 0
      let at = getEnv("VORTEX_FUZZ_AT")
      proc runFile(path: string) =
        # Noted before it runs: a Defect (--panics:on) and a sanitizer end the process, so
        # nothing could tell afterwards which input it was.
        if at.len > 0: writeFile(at, path)
        discard posix.alarm(30)                 # a hang fails too
        runOne(readFile(path))
        inc runs
      if paramCount() == 0:
        runOne(readAll(stdin))
        inc runs
      for i in 1 .. paramCount():
        let p = paramStr(i)
        if dirExists(p):
          for f in walkDirRec(p): runFile(f)
        elif fileExists(p): runFile(p)
        else: quit("no such input: " & p, 2)
      discard posix.alarm(0)
      echo "replayed ", runs, " inputs"
      if runs == 0: quit(2)
    main()
