## A value that ORC lists as a possible cycle while it is being built, for the
## suites that move one to another thread.

type Tree* = ref object
  parent*, next*: Tree
  kids*: seq[Tree]
  name*: string

proc build*(n: int): Tree =
  result = Tree(name: "root")
  var last = result
  for i in 0 ..< n:
    let t = Tree(name: "leaf", parent: last)
    last.next = t
    last = t
  result.kids.add last

proc count*(t: Tree): int =
  var at = t
  while at != nil:
    inc result
    at = at.next
