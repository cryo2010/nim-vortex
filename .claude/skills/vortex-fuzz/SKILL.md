---
name: vortex-fuzz
description: >-
  Start and monitor vortex fuzzing from a plain-English prompt, one parallel opus agent per
  target, and fix what it finds.
  prompt (string): what to fuzz. Understood hints:
  target = http1|http2|http3|websockets|fields|decoding|routing|all, or a name from
  fuzz/targets.txt; duration per target = e.g. "2 hours", "30m"; intensity = light|normal|deep;
  plus optional workers and a seed.
  Example: "/vortex-fuzz Fuzz http2 and websockets for 2 hours, deep".
disable-model-invocation: true
arguments: prompt
allowed-tools: Bash, Read, Edit, Write, Agent, Monitor
---

# vortex-fuzz

Orchestrate the following task: $ARGUMENTS. Turn the task into one fuzz run per target. Fan out to opus 5.6 agents (up to 10 in parallel), one per target, that run it, watch it and report findings back to you. Once an agent reports a finding, let the others finish; fix the issues; launch an adversarial code review focused on correctness, edge cases, security, testability and simplification; fix the review issues; run the unit tests in a loop 10 times; then restart the fanned out run. Drive an autonomous **find → fix → restart** loop until one complete round is clean on every target. Do not defer any part of the fixes, and fix any new issues that you discover along the way. Then open a PR, fix any CI failures and merge once CI is green. Make hard decisions yourself since the user is afk, and provide a report afterwards.

`$prompt` is the whole invocation text (also `$ARGUMENTS`). If it is empty, ask the user what to
fuzz and stop.

Read `fuzz/README.md` first. It has the settings, the targets with what each checks, and how to
work on a finding.

## 1. Parse the prompt into targets

Set only what the prompt names, and leave the rest to the defaults.

| The prompt says | `VORTEX_FUZZ_TARGET` |
| --- | --- |
| http/1, h1 | `http1` |
| http/2, h2, hpack | `http2` |
| http/3, h3, quic | `http3` |
| websocket, ws | `ws` |
| headers, fields, ranges, cookies, proxy protocol, response splitting | `fields` |
| body, gzip, brotli, zstd, compression, multipart, forms, json | `decode` |
| router, routes, static files, path traversal | `routing` |
| everything, all, or nothing named | `all` |

- `VORTEX_FUZZ_SECONDS`: the duration, **per target**. "2 hours" is `7200`. Without one: `1800`.
- `VORTEX_FUZZ_INTENSITY`: "quick", "smoke" are `light`; "deep", "thorough", "overnight",
  "before a release" are `deep`; otherwise `normal`.
- `VORTEX_FUZZ_JOBS`: as named; otherwise the host's cores (`docker info --format '{{.NCPU}}'`)
  divided by the number of targets that run at once, at least 1.
- `VORTEX_FUZZ_SEED`: only if named.
- `VORTEX_RUN_ID`: always, `vxf-<target>`. The image and the container get the name
  `vortex-fuzz-vxf-<target>`.

`bash fuzz/run.sh --list <groups>` prints the targets of a group. Each of them is one cell, for
one agent. With more than 10, start the next when one ends. Say how long it all takes, then
print the list and one command as an example, and go on without waiting for an answer:

```
4 targets: hpack h2conn wsframe wsconn, e.g.
VORTEX_FUZZ_TARGET=h2conn VORTEX_FUZZ_SECONDS=7200 VORTEX_FUZZ_INTENSITY=deep VORTEX_FUZZ_JOBS=2 VORTEX_RUN_ID=vxf-h2conn nimble fuzz
```

## 2. One agent per target

Commit first: the image is a copy of the worktree, so nobody edits `src/` or `fuzz/` until all
the images are built. Run `bash fuzz/selftest.sh` in the image once per session (see
`fuzz-selftest` in `ci.yml`): a runner that reports nothing would make the whole round worthless.

Launch the agents in a single message (`subagent_type: claude`, `model: opus`). Each prompt has:

- **The command**, run from the root of the repository, detached and under `caffeinate -i` on a
  Mac, with its output in `<scratchpad>/fuzz-<target>.log`.
- **How to watch it**: a Bash `run_in_background` loop that ends with the run and prints why.
  Only the verdict lines count, not nimble's exit code:
  - clean: `== fuzz: all targets ok ==`
  - found: `== fuzz <target>: FINDING fuzz/findings/<target>/<file> ==`
  - broken: `== fuzz <target>: ERROR ==`, `== fuzz <target>: NO RUNS ==`, `run.sh:`, or a
    container that is gone without a verdict (`docker ps --filter name=vortex-fuzz-vxf-<target>`)

  With `deep` the log shows three runs, one after the other. A log that does not grow for five
  minutes while the container runs is a hang of the harness, and a finding too.
- **On a finding**: keep the input and its `.log`. Minimize it with `VORTEX_FUZZ_MODE=minimize`,
  `VORTEX_FUZZ_INPUT=<file>` and `VORTEX_FUZZ_SECONDS=120`. Replay the small one to see that it
  fails the same way.
- **On a clean run**: `VORTEX_FUZZ_MODE=merge`, then `VORTEX_FUZZ_MODE=coverage`, and name the
  parts of the target's source files that no input reaches.
- **Rules**: no edits, no commits, no fixes. Do not stop containers of others.
- **What to return**: target, verdict, number of runs, size of the corpus before and after, the
  first lines of the failure, the paths of the inputs, and the parts not reached.

## 3. While they run

Set a `ScheduleWakeup` of about 1200 s in case an agent hangs. Wait for all of them before you
edit anything.

## 4. Findings

1. Create the branch once, `fix/fuzz-<slug>` off `main`.
2. One finding after the other. First decide who is wrong: vortex, or what the target expects.
   RFCs and vortex's documentation decide, not what is easier to change. Never make a check
   weaker just to make a finding go away: say in the commit why it was wrong.
3. Look for the same mistake elsewhere: what fails on HTTP/2 often fails on HTTP/3.
4. Each fix has a unit test that fails without it, the small input as a seed
   (`fuzz/seeds/<target>/<what it is>`), a line in `CHANGELOG.md` if users can notice, and a
   commit of its own. Semantic messages, no attribution. Do not describe how to exploit a bug
   in a public text; ask nobody, just keep to what was fixed.
5. Adversarial review by an agent that did not write the fix, then fix what it says.
6. Unit tests 10 times, `nimble sanitize` once.
7. Improve a target with a part that no input reaches: a seed, a word in the dictionary, or a
   new step in its script.
8. Start the whole round again, with the full time.

## 5. Finish

After a clean round: push, open the PR, fix what CI says, merge when it is green. Close the
issues with the label `fuzz` that this fixes (`Fixes #N`, one line each).

The report, in Markdown:

- what was run: targets, time, intensity, workers, rounds
- a table: target, runs, corpus before and after, lines reached, verdict of each round
- each finding: what was wrong, in one line, and the commit
- what was improved in the targets, and what is still not reached
- the PR
