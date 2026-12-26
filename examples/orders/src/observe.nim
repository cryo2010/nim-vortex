## The access log, the error log and the request metrics, from vortex's hooks.

import std/[strutils, times]
import vortex/lifecycle
import jsonlog, metrics

proc traceIds*(header: string): tuple[traceId, parentId: string] =
  ## The ids in a W3C `traceparent` header; both "" when it is not valid.
  const lowerHex = {'0' .. '9', 'a' .. 'f'}
  if header.len < 55 or header[2] != '-' or header[35] != '-' or header[52] != '-':
    return
  let version = header[0 .. 1]
  if not version.allCharsInSet(lowerHex) or version == "ff" or
     (version == "00" and header.len != 55) or
     (header.len > 55 and header[55] != '-'): return
  let (trace, parent) = (header[3 .. 34], header[36 .. 51])
  if not trace.allCharsInSet(lowerHex) or not parent.allCharsInSet(lowerHex) or
     not header[53 .. 54].allCharsInSet(lowerHex): return
  if trace.allCharsInSet({'0'}) or parent.allCharsInSet({'0'}): return
  (trace, parent)

proc requestId(info: RequestInfo): string =
  result = info.header("x-request-id")
  if result.len > 64 or not result.allCharsInSet(Letters + Digits + {'-', '_', '.'}):
    result = ""

proc addRequest(f: var Fields, info: RequestInfo) =
  f.add "client", info.remoteAddress
  f.add "method", info.httpMethod
  f.add "path", info.path
  f.add "route", info.route
  f.add "protocol", $info.protocol
  f.add "request_id", info.requestId
  let (traceId, parentId) = traceIds(info.header("traceparent"))
  f.add "trace_id", traceId
  f.add "parent_id", parentId

proc onComplete*(info: RequestInfo) {.gcsafe.} =
  let us = info.duration.inMicroseconds
  countRequest(info.httpMethod, info.route, $info.outcome, info.status,
               info.bytesSent, us)
  var f: Fields
  f.addRequest info
  f.add "status", info.status
  f.add "bytes", info.bytesSent
  f.add "duration_us", us
  f.add "outcome", $info.outcome
  log "request", f

proc onError*(info: RequestInfo, error: ref Exception) {.gcsafe.} =
  countException(info.route)
  var f: Fields
  f.addRequest info
  f.add "error", $error.name
  f.add "message", error.msg
  log "exception", f
