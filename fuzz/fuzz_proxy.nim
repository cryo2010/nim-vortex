## Fuzz target: the PROXY protocol header, v1 and v2, and the trust in who sends it.
##
## The verdict is the same however the header arrives, and the address in it is one.
import std/[net, strutils]
import vortex/proxyprotocol
include ./fuzzlib

fuzzMain:
  let whole = parseProxyHeader(input)
  var seen = ProxyResult(kind: ppNeedMore)
  for n in 0 .. min(input.len, 400):
    seen = parseProxyHeader(input.toOpenArray(0, n - 1))
    if seen.kind != ppNeedMore: break
  if input.len <= 400 or seen.kind != ppNeedMore:
    doAssert seen == whole, "the cuts change the verdict: " & $whole & " / " & $seen
  doAssert input.len < proxyPeek or whole.kind != ppNeedMore, "waits for more than proxyPeek"
  case whole.kind
  of ppProxy, ppLocal:
    doAssert whole.consumed in 8 .. 16 + 65535
    # A v1 line is all there; of a v2 header the end may still be on its way.
    if input.startsWith("PROXY "):
      doAssert whole.consumed <= min(input.len, 107)
      doAssert input[whole.consumed - 2 ..< whole.consumed] == "\r\n"
  else: doAssert whole.consumed == 0
  doAssert (whole.src.len > 0) == (whole.kind == ppProxy)
  if whole.kind == ppProxy:
    doAssert isIpAddress(whole.src), "no address: " & whole.src
    doAssert isTrustedProxy(whole.src, [whole.src]), "does not match itself"
    doAssert isTrustedProxy(whole.src, [whole.src & "/0"]) or ':' in whole.src
  let cut = input.find('\n')
  if cut >= 0:                                   # any peer, any list
    discard isTrustedProxy(input[0 ..< cut], input.substr(cut + 1).split('\n'))
    doAssert isTrustedProxy(input[0 ..< cut], [])             # no list: trusts any
