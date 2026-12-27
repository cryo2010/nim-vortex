import std/[strutils, unittest]
import ../src/tokens

const secret = "0123456789abcdef0123456789abcdef"

suite "playback tokens":
  test "good for one stream until it expires":
    let token = playToken(secret, "demo", 60)
    check mayPlay(secret, "demo", token)
    check not mayPlay(secret, "other", token)
    check not mayPlay(secret & "x", "demo", token)
    check not mayPlay(secret, "demo", playToken(secret, "demo", -1))
    check token.allCharsInSet(Letters + Digits + {'.', '-', '_'})

  test "a changed or malformed token is refused":
    let token = playToken(secret, "demo", 60)
    let dot = token.find('.')
    check not mayPlay(secret, "demo", "9" & token)
    check not mayPlay(secret, "demo", token[0 .. ^2])
    check not mayPlay(secret, "demo", token & "A")
    for bad in ["", ".", token[0 ..< dot], token[dot .. ^1], "x" & token[dot .. ^1],
                "99999999999999999999" & token[dot .. ^1]]:
      check not mayPlay(secret, "demo", bad)

  test "secrets of different length or content differ":
    check sameSecret("abc", "abc")
    check not sameSecret("abc", "abd") and not sameSecret("abc", "ab")
