## Fuzz target: the PROXY protocol header, v1 and v2, and the trust in who sends it.
##
## The verdict is the same however the header arrives, and the address in it is one.
import std/[net, strutils]
import vortex/proxyprotocol
include ./fuzzlib

type Bits = object
  ## An address as bits. An IPv4 one is the IPv6 address that stands for it.
  known: bool
  isV4: bool                                     ## written as one
  text: string

proc bitsOf(s: string): Bits =
  var ip: IpAddress
  try: ip = parseIpAddress(s)
  except ValueError: return
  result.known = true
  result.isV4 = ip.family == IpAddressFamily.IPv4
  if result.isV4:
    result.text = repeat('0', 80) & repeat('1', 16)
    for b in ip.address_v4: result.text.add toBin(int(b), 8)
  else:
    for b in ip.address_v6: result.text.add toBin(int(b), 8)

proc inRange(peer: Bits, entry: string): bool =
  ## Is the peer in the range, by comparing digits?
  let e = entry.strip
  let slash = e.rfind('/')
  let net = bitsOf(if slash < 0: e else: e[0 ..< slash])
  if not net.known or not peer.known: return false
  var bits = 128
  if slash >= 0:
    let digits = e.substr(slash + 1)
    if digits.len == 0 or not digits.allCharsInSet(Digits): return false
    bits = 0
    for d in digits: bits = min(1000, bits * 10 + ord(d) - ord('0'))
    if net.isV4: bits += 96
    if bits > 128: return false
  # A range of more than all IPv4 addresses has none of them, and one that is written with
  # such an address (`::ffff:10.0.0.0/8`) has nobody: vortex rather trusts too few.
  const mapped = repeat('0', 80) & repeat('1', 16)
  if bits < 96 and (peer.text.startsWith(mapped) or net.text.startsWith(mapped)): return false
  peer.text[0 ..< bits] == net.text[0 ..< bits]

proc plainEntry(entry: string): bool =
  ## Nothing that parseInt takes and an operator would not write, such as `/+8` or `/1_6`.
  let slash = entry.rfind('/')
  slash < 0 or entry.substr(slash + 1).allCharsInSet(Digits)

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
    # The source, as the header has it.
    let said = if input.startsWith("PROXY "): bitsOf(input.split(' ')[2])
               elif ord(input[13]) shr 4 == 1:
                 bitsOf(join([$ord(input[16]), $ord(input[17]), $ord(input[18]), $ord(input[19])], "."))
               else:
                 var b = Bits(known: true)
                 for i in 16 ..< 32: b.text.add toBin(ord(input[i]), 8)
                 b
    doAssert bitsOf(whole.src) == said, "another address than the header's: " & whole.src
    doAssert isTrustedProxy(whole.src, [whole.src]), "does not match itself"
    doAssert isTrustedProxy(whole.src, [whole.src & "/0"]) or ':' in whole.src
  let cut = input.find('\n')
  if cut >= 0:                                   # any peer, any list
    let peer = input[0 ..< cut]
    let list = input.substr(cut + 1).split('\n')
    var wanted, plain = false
    plain = true
    for e in list:
      plain = plain and plainEntry(e.strip)
      wanted = wanted or inRange(bitsOf(peer), e)
    let trusted = isTrustedProxy(peer, list)
    if plain: doAssert trusted == wanted, "trust in " & peer & " from " & $list
    doAssert isTrustedProxy(input[0 ..< cut], [])             # no list: trusts any
