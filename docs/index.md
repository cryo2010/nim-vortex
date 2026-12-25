---
# The home layout never shows the sidebar, so this is a doc page; the theme
# renders the hero and feature cards.
layout: doc
aside: false
editLink: false
lastUpdated: false
prev: false
next: false
hero:
  name: vortex
  text: HTTP/1.1, 2 and 3 for Nim
  tagline: A fast server with TLS, streaming, SSE and WebSockets.
  actions:
    - theme: brand
      text: Quick start
      link: /guide/quick-start
    - theme: alt
      text: Installation
      link: /guide/installation
    - theme: alt
      text: GitHub
      link: https://github.com/cryo2010/nim-vortex
features:
  - title: Three protocols, one API
    details: HTTP/1.1, HTTP/2 and HTTP/3 over QUIC, with automatic Alt-Svc advertisement so clients upgrade.
    link: /guide/introduction#features
  - title: Sync or async
    details: Plain procs, std/asyncdispatch or chronos. Pick one with a single import.
    link: /guide/choosing-a-server
  - title: Blocking work made safe
    details: "req.blocking: moves sync DB drivers, file IO and CPU work to a worker pool, checked at compile time."
    link: /guide/handlers#blocking-work
  - title: Streaming with backpressure
    details: End-to-end flow control for uploads, downloads and Server-Sent Events on all three protocols.
    link: /guide/streaming
  - title: WebSockets everywhere
    details: The same handler API over ws, wss, HTTP/2 and HTTP/3.
    link: /guide/websockets
  - title: Security-minded
    details: TLS with SNI, mTLS, OCSP stapling and hot reload, plus bounded requests and hardened cookies.
    link: /guide/security
---

## A first look

```nim
import vortex/asyncdispatch

proc report(req: Request, res: Response) {.async.} =
  let user = await loadUser(req.param("id"))   # async work on the loop
  let data = req.blocking(user):   # move `user` to the worker pool, suspend here
    buildReport(user)              # blocking / CPU work is safe here; result moves back
  res.send(Http200, data)          # object/JSON body -> application/json automatically

var app = newVortex()
app.get("/report/:id", report)
app.serve(8080)
```
