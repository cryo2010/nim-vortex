# Fuzzing

Coverage-guided fuzzing ([libFuzzer](https://llvm.org/docs/LibFuzzer.html)) of everything in
vortex that takes bytes from a client. The fuzzer changes inputs at random, keeps those that
reach new code, and goes on from them. Each target says what must hold, so it finds wrong
answers as well as crashes.

```sh
nimble fuzz                                              # every target, a minute each
nimble fuzzHttp2                                         # one group
VORTEX_FUZZ_TARGET=h2conn,wsconn VORTEX_FUZZ_SECONDS=3600 VORTEX_FUZZ_JOBS=8 nimble fuzz
```

It runs in Docker. The last line is the verdict: `== fuzz: all targets ok ==`, or
`== fuzz: FAILURES in ... ==`.

## Settings

| Variable | Values | Default |
|---|---|---|
| `VORTEX_FUZZ_TARGET` | targets, groups, a list with commas, `all` | `all` |
| `VORTEX_FUZZ_SECONDS` | per target | `60` |
| `VORTEX_FUZZ_INTENSITY` | `light`, `normal`, `deep` | `normal` |
| `VORTEX_FUZZ_JOBS` | worker processes per target | `1` |
| `VORTEX_FUZZ_MODE` | see below | `run` |
| `VORTEX_FUZZ_SEED` | repeats a run (exactly only with one worker) | random |
| `VORTEX_FUZZ_INPUT` | one input to replay or minimize, in `fuzz/findings` or `fuzz/seeds` | |
| `VORTEX_RUN_ID` | keeps runs at the same time apart | |

Time and workers say how much to search, the intensity how:

- **`light`**: inputs of up to 1 KiB. Quick, for pull requests.
- **`normal`**: up to 4 KiB, and the fuzzer also learns from how close a comparison came
  ("value profile"), which gets it past lengths and magic numbers.
- **`deep`**: the time in three parts: as `normal`; inputs of up to 64 KiB, for limits and
  windows; and a build with Nim's checks but without sanitizers, which tries many more
  inputs per second. Give it an hour or more.

Which to use: a minute while you work on a parser, half an hour at `normal` before a larger
change is merged, a night at `deep` with as many workers as there are cores before a release.
If a run finds no new inputs for a long time (`NEW` no longer shows in its output), more of the
same does little. Another intensity, better seeds or a better target does more.

| Mode | |
|---|---|
| `run` | look for new inputs |
| `replay` | run the seeds and the corpus once, or `VORTEX_FUZZ_INPUT` |
| `merge` | shrink the corpus to the inputs that matter, and those that fail |
| `coverage` | an HTML report in `fuzz/coverage/<target>` of the lines that were reached |
| `minimize` | make `VORTEX_FUZZ_INPUT` as small as it can be, in `VORTEX_FUZZ_SECONDS` |

## Targets

`targets.txt` is the list that the tasks and the CI read.

| Group | Target | What it runs | What must hold |
|---|---|---|---|
| `http1` | `h1` | the request parser | the same verdict whole and in pieces; requests keep their boundaries; limits hold |
| | `h1conn` | a connection | the same requests and answers however the input is cut; answers complete and in order |
| `http2` | `hpack` | the header codec | round trip; table and list sizes within bounds |
| | `h2conn` | a connection | every server frame is checked against a model of the client |
| `http3` | `h3conn` | request streams over QUIC | as `h2conn`, for clients that keep to the rules |
| | `quic` | datagrams: lost, late, changed, from elsewhere, made up | no more than 3 times what an address sent that has not answered yet; new clients are served |
| `ws` | `wsframe`, `wsdeflate` | frames, compression | round trip; the same in pieces; output is bounded |
| | `wsconn` | a WebSocket over HTTP/1.1 and HTTP/2 | messages arrive exactly, text is UTF-8, `onClose` runs once |
| `fields` | `values` | names, lengths, ranges, dates, tags, cookies, `Forwarded` | agrees with a plain second implementation |
| | `proxy` | the PROXY header, trusted proxies | the same in pieces; the address is one |
| | `response` | response heads and trailers | no field that the application did not set |
| `decode` | `inflate`, `multipart`, `json` | bodies | round trip; output and depth are bounded; JSON that `std/json` writes is taken and means the same |
| `routing` | `router` | the route tree | finds what a plain search finds |
| | `dispatch` | a router behind the event loop | methods, captures, `Allow`, and body limits are as a plain table has them |
| | `static` | static files, through the worker | nothing outside the directory; content and ranges are right |

The connection targets run vortex's event loop itself (`loopharness.nim`). Between two passes
of it the harness plays the clients, the application and the worker. They are built with
`-d:vortexFuzz`, which replaces the clock and the random numbers (`src/vortex/clock.nim`,
`entropy.nim`), so that an input always does the same and a timeout takes no time. For QUIC,
OpenSSL's random numbers, the certificate and the ports in connection ids are fixed too
(`h3harness.nim`).

Not covered: the async adapters and the real worker pool, whose threads make no two runs alike
(the stress runs and ThreadSanitizer are for those), and what is inside OpenSSL, ngtcp2 and
nghttp3, which have fuzzers of their own.

## When something is found

The input is in `fuzz/findings/<target>/`, with a log next to it that has the stack trace.

1. Replay it: the run prints the command.
2. Make it small: the same with `VORTEX_FUZZ_MODE=minimize`.
3. See what goes on, for the connection targets: compile the target with `-d:fuzzTrace`.
4. Is vortex wrong, or what the target expects? Both happen.
5. Fix it, with a unit test, and put the input in `fuzz/seeds/<target>/` under a name that says
   what it is. CI replays the seeds on each pull request.

The Claude skill `/vortex-fuzz` does all this from a prompt, such as
`/vortex-fuzz Fuzz http2 and websockets for 2 hours, deep`.

## In CI

- On a pull request (`ci.yml`): the seeds, then 2 minutes per target at `light`.
- Every night at 02:00 UTC (`fuzz.yml`, also by hand): 30 minutes per target with 4 workers. The
  corpus is kept from night to night. A finding fails the job, is kept as an artifact, and gets
  an issue with the label `fuzz`. So does a job that failed without one. On Sundays there are coverage reports too.
- `selftest.sh` plants bugs and checks that the runner reports them, `report_test.sh` checks the
  script that opens the issues.

## A new target

`fuzz_<name>.nim` includes `fuzzlib.nim` and calls `fuzzMain:` with a body that gets `input`.
Any Defect or exception that escapes it is a finding, so catch those that are documented for
bad input, and nothing more. Then a line in `targets.txt`, some seeds in `seeds/<name>/`, and if
it helps, words of the format in `dict/<name>.dict`. Compiler options go in
`fuzz_<name>.nims`.

A target that only waits for a crash finds little. Say what must hold, and do not use vortex's
own code for it: a model of the other side, or a second, plain implementation. Then break the
code on purpose and see that the target notices.

nim-navi has the same setup, with `NAVI_` for `VORTEX_`.
