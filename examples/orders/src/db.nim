## One Postgres connection per worker thread, on db_connector's libpq bindings.
##
## `query` goes through libpq's asynchronous calls to put a deadline on every
## statement: `statement_timeout` is enforced by the server, so it does not help
## when the server itself has stopped.

import std/[atomics, monotimes, posix, strutils, times]
import db_connector/postgres
import metrics

type
  DbUnavailable* = object of CatchableError
    ## The database is unreachable, or did not answer in time. Whether the last
    ## statement took effect is not known.
    lost*: bool                 ## an open connection broke: a new one may do
  DbError* = object of CatchableError
    ## The database refused the statement.
    sqlState*: string
  Row* = seq[string]            ## NULL reads as ""

var
  conn {.threadvar.}: PPGconn
  timeoutMs {.threadvar.}: int

proc disconnect*() {.gcsafe.} =
  if conn != nil:
    pqfinish(conn)
    conn = nil

proc unavailable(msg: string, lost = true) {.noreturn.} =
  disconnect()
  raise (ref DbUnavailable)(msg: msg.strip(), lost: lost)

proc connect*(url: string, statementTimeoutMs: int) {.gcsafe.} =
  ## Open this thread's connection if it has none. libpq bounds the wait with the
  ## `connect_timeout` of the URL.
  timeoutMs = statementTimeoutMs
  if conn != nil: return
  conn = pqconnectdb(url.cstring)
  if conn == nil or pqstatus(conn) != CONNECTION_OK:
    dbUnavailable.atomicInc()
    unavailable("connect: " & (if conn == nil: "out of memory" else: $pqerrorMessage(conn)),
                lost = false)
  dbConnects.atomicInc()

proc connected*(): bool = conn != nil

proc awaitResult(deadline: MonoTime): PPGresult =
  while pqisBusy(conn) != 0:
    let left = (deadline - getMonoTime()).inMilliseconds
    if left <= 0:
      dbTimeouts.atomicInc()
      unavailable("no answer within " & $timeoutMs & " ms", lost = false)
    var p = TPollfd(fd: pqsocket(conn), events: POLLIN)
    if poll(addr p, 1, cint(left)) > 0 and pqconsumeInput(conn) == 0:
      unavailable($pqerrorMessage(conn))
  pqgetResult(conn)

proc query*(sql: string, params: varargs[string]): seq[Row] {.discardable, gcsafe.} =
  if conn == nil: unavailable("not connected")
  let deadline = getMonoTime() + initDuration(milliseconds = timeoutMs)
  let values = allocCStringArray(params)
  let sent = pqsendQueryParams(conn, sql.cstring, int32(params.len), nil, values,
                               nil, nil, 0)
  deallocCStringArray(values)
  if sent == 0: unavailable($pqerrorMessage(conn))
  var state, message = ""
  while true:
    let res = awaitResult(deadline)
    if res == nil: break
    case pqresultStatus(res)
    of PGRES_TUPLES_OK:
      for r in 0'i32 ..< pqntuples(res):
        var row = newSeq[string](pqnfields(res))
        for c in 0'i32 ..< pqnfields(res): row[c] = $pqgetvalue(res, r, c)
        result.add row
    of PGRES_COMMAND_OK: discard
    else:
      state = $pqresultErrorField(res, ord('C'))        # PG_DIAG_SQLSTATE
      message = ($pqresultErrorMessage(res)).strip()
    pqclear(res)
  if message.len == 0 and state.len == 0 and pqstatus(conn) == CONNECTION_OK: return
  # 08: connection errors. 57P: shut down, crashed, or still starting.
  if pqstatus(conn) != CONNECTION_OK or state.startsWith("08") or
     state.startsWith("57P"):
    unavailable(if message.len > 0: message else: "connection lost")
  raise (ref DbError)(msg: message & " (SQLSTATE " & state & ")", sqlState: state)

proc script*(sql: string) =
  ## Several statements in one string, without parameters or a deadline.
  let res = pqexec(conn, sql.cstring)
  let status = pqresultStatus(res)
  let message = $pqresultErrorMessage(res)
  pqclear(res)
  if status notin {PGRES_COMMAND_OK, PGRES_TUPLES_OK}:
    raise newException(DbError, message.strip())

template transaction*(body: untyped) =
  query("begin")
  var done = false
  try:
    body
    query("commit")
    done = true
  finally:
    if not done and connected():
      try: query("rollback")
      except DbUnavailable, DbError: disconnect()
