## Who is asking: a bearer token of an API client, or a browser's session cookie.
## Both are rows in Postgres that hold only a hash of the secret, so any replica
## accepts them and deleting the row revokes them at once.

import std/strutils
import vortex
import apierror, db, secrets

type Principal* = object
  tenant*: string
  user*: string                 ## "" for an API token
  session*: string              ## the session row's key; "" for an API token
  csrf: string

const unauthorized = "sign in, or send a valid bearer token"

proc authenticate*(req: Request, sessionSecrets: seq[string]): Principal =
  let header = req.header("authorization")
  if header.len > 0:
    # A request that carries an Authorization header is judged by it alone.
    if header.toLowerAscii.startsWith("bearer "):
      let rows = query("select tenant_id from api_tokens where token_hash = $1",
                       sha256Hex(header[7 .. ^1].strip()))
      if rows.len == 1: return Principal(tenant: rows[0][0])
  else:
    let id = req.sessionId(sessionSecrets)
    if id.len > 0:
      let key = sha256Hex(id)
      let rows = query("select tenant_id, user_id, csrf_token from sessions " &
                       "where id_hash = $1 and expires_at > now()", key)
      if rows.len == 1:
        return Principal(tenant: rows[0][0], user: rows[0][1], session: key,
                         csrf: rows[0][2])
  raise newApiError(401, "unauthorized", unauthorized,
                    headers = @[("WWW-Authenticate", "Bearer")])

proc requireCsrf*(req: Request, who: Principal) =
  ## A browser attaches the cookie to a request another site made, but cannot be
  ## made to attach this header. A bearer token is never attached on its own.
  if who.session.len > 0 and not sameSecret(req.header("x-csrf-token"), who.csrf):
    raise newApiError(403, "csrf", "X-CSRF-Token is missing or not this session's")
