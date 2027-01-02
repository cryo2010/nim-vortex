import std/[json, monotimes, strutils, times, unicode, unittest]
import vortex
import ../src/[apierror, jsonlog, observe, secrets, validation]

template status(body: untyped): int =
  var s = 0
  try: discard body
  except ApiError as e: s = e.status
  s

suite "validation":
  test "a good order":
    let o = parseNewOrder(parseJson("""{"currency":"EUR","reference":"r 1",
      "items":[{"sku":"A-1","quantity":2,"unitPriceCents":50}]}"""))
    check o.total == 100
    check o.reference == "r 1"
  test "malformed JSON is a 400, a wrong shape a 422":
    for body in ["", "{", "{}x", "\xff", "[".repeat(100_000)]:
      check status(parseBody("application/json", body)) == 400
    for body in ["[]", "1", "\"x\"", "null"]:
      check status(parseBody("application/json", body)) == 422
    check status(parseBody("text/plain", "{}")) == 415
  test "every wrong field is named":
    try:
      discard parseNewOrder(%*{"currency": "eu", "items": [
        {"sku": "a b", "quantity": 0, "unitPriceCents": 1.5}, 3], "extra": 1})
      fail()
    except ApiError as e:
      var names: seq[string]
      for f in e.fields: names.add f.field
      check names == ["extra", "currency", "items[0].sku", "items[0].quantity",
                      "items[0].unitPriceCents", "items[1]"]
      check parseJson(e.body)["error"]["fields"].len == 6
  test "an echoed field name is cut between characters":
    try:
      discard parseNewOrder(%*{"x".repeat(63) & "\u00e9": 1})
      fail()
    except ApiError as e:
      check validateUtf8(e.body) < 0
      check e.fields[0].field == "x".repeat(63)
  test "a huge number is not a string":
    check status(parseNewOrder(parseBody("application/json", """{"currency":"EUR",
      "reference":99999999999999999999,
      "items":[{"sku":"a","quantity":1,"unitPriceCents":1}]}"""))) == 422
  test "cursors":
    for n in [1'i64, 42, high(int64)]: check parseCursor(encodeCursor(n)) == n
    check parseCursor("") == high(int64)
    for bad in ["x", "MTow", "MTotMQ", "!!!!", encodeCursor(5) & "=", "MjoxMg"]:
      check status(parseCursor(bad)) == 400
  test "limits, keys and ids":
    check parseLimit("") == 20 and parseLimit("100") == 100
    for bad in ["0", "101", "-1", "1e2", "99999999999999999999"]:
      check status(parseLimit(bad)) == 400
    check status(parseIdempotencyKey("")) == 400
    check status(parseIdempotencyKey("a b")) == 400
    check status(parseIdempotencyKey("a".repeat(129))) == 400
    check isOrderId("ord_0123456789abcdef01234567")
    check not isOrderId("ord_0123456789ABCDEF01234567")

suite "log":
  test "bytes that are not UTF-8 are escaped one by one":
    # A surrogate, a form that is too long, above U+10FFFF, cut short.
    for bad in ["\xED\xA0\x80", "\xE0\x80\x80", "\xF0\x80\x80\x80", "\xF4\x90\x80\x80",
                "\xF5\x90\x90\x90", "\xC3"]:
      var line: string
      line.addJson "a" & bad
      var want = "\"a"
      for c in bad: want.add "\\u00" & toHex(ord(c), 2)
      check line == want & "\""
  test "UTF-8 stays as it is":
    var line: string
    line.addJson "h\u00e9 \u20ac \u{1F600}"
    check line == "\"h\u00e9 \u20ac \u{1F600}\""

suite "secrets":
  test "passwords":
    let h = hashPassword("correct")
    check checkPassword("correct", h)
    check not checkPassword("wrong", h)
    check not checkPassword("correct", "")
    check h != hashPassword("correct")
  test "a login for an unknown user takes as long as one for a known one":
    let known = hashPassword("correct")
    proc fastest(hash: string): Duration =
      result = initDuration(hours = 1)
      for i in 1 .. 5:
        let t = getMonoTime()
        discard checkPassword("wrong", hash)
        result = min(result, getMonoTime() - t)
    let (a, b) = (fastest(known), fastest(""))
    check a < b * 2 and b < a * 2
  test "sameSecret":
    check sameSecret("abc", "abc")
    check not sameSecret("abc", "abd")
    check not sameSecret("", "x")

suite "traceparent":
  test "valid":
    let (t, p) = traceIds("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
    check t == "4bf92f3577b34da6a3ce929d0e0e4736" and p == "00f067aa0ba902b7"
  test "invalid":
    for h in ["", "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7",
              "ff-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
              "00-4BF92F3577B34DA6A3CE929D0E0E4736-00f067aa0ba902b7-01",
              "00-00000000000000000000000000000000-00f067aa0ba902b7-01",
              "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01-x"]:
      check traceIds(h).traceId == ""
