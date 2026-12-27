## Errors that answer a request, as `{"error": {code, message, fields}}`.

import std/json

type
  FieldProblem* = tuple[field, message: string]
  ApiError* = object of CatchableError
    status*: int
    code*: string
    fields*: seq[FieldProblem]
    headers*: seq[(string, string)]

proc newApiError*(status: int, code, msg: string, fields: seq[FieldProblem] = @[],
                  headers: seq[(string, string)] = @[]): ref ApiError =
  (ref ApiError)(msg: msg, status: status, code: code, fields: fields,
                 headers: headers)

proc body*(e: ref ApiError): string =
  let error = %*{"code": e.code, "message": e.msg}
  if e.fields.len > 0:
    let list = newJArray()
    for (field, message) in e.fields:
      list.add %*{"field": field, "message": message}
    error["fields"] = list
  $ %*{"error": error}
