## What there is once per server start beyond `ServerShared`, in the same memory
## and, like that, never freed: every handle finds it, on any thread, at any time.

import ./connection, ./settings

type ServerState = object
  shared: ServerShared            ## first: a ptr to this is a ptr to the whole
  forwardedHeaders: ForwardedHeaders

static: doAssert offsetOf(ServerState, shared) == 0

proc newServerShared*(config: VortexConfig): ptr ServerShared =
  ## The only way a server may get one, or `state` reads past its end.
  let s = createShared(ServerState)
  s.forwardedHeaders = config.forwardedHeaders
  addr s.shared

proc state(shared: ptr ServerShared): ptr ServerState =
  cast[ptr ServerState](shared)

proc forwardedHeaders*(shared: ptr ServerShared): ForwardedHeaders =
  shared.state.forwardedHeaders
