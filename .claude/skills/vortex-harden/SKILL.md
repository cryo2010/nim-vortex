---
name: vortex-harden
description: >-
  Harden vortex by trying to break it from the outside: opus agents attack a running server
  through HTTP client interactions across every major functional area, without reading the
  source. Everything found gets an issue and a PR, adversarial opus reviews, a short stress
  run, and a merge once CI is green.
  Example: "/vortex-harden".
disable-model-invocation: true
---

# vortex-harden

Let's harden vortex. Without inspecting the vortex source code, try to break it using HTTP client
interactions. Be sure to cover every major functional area. Everything is fair game; we're just
trying to fix anything that might bring down the server before we release v1.0.0.

Fan out to opus 5.6 agents for various approaches and investigations. Create issues and PRs for any
issues/failures/bugs that you encounter, and do not defer any part of the fixes.

Launch adversarial code reviews using opus 5.6 agents that focus on correctness, security,
testability and simplification. Fix any review issues and validate the changes using a short stress
run (e.g. 15 seconds: `VORTEX_PROTO=all VORTEX_CLIENT=all VORTEX_SECONDS=15 VORTEX_REPORT_SECONDS=2
nimble stress`).

Monitor the CI jobs, fix any failures and merge once green. Make hard decisions yourself since the
user is afk, and provide a report afterwards.

The no-source rule applies to finding bugs, so that the attacks are not shaped by what the code
appears to handle. Once a failure is reproduced from the client side, the agents that fix and review
it read the source as usual.
