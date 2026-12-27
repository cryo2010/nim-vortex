## Compile-time guard for the values that cross into `req.blocking`.
##
## A `blocking:` body runs on a worker thread; only value data can safely cross
## the loop/worker boundary. A `ref`/`ptr`/`closure` (top-level or nested in a
## field) is *shared*, not copied, so mutating it there races the loop thread --
## a silent data race (see the cross-thread ORC rules). This module rejects such
## arguments at compile time, and provides the sanctioned escape: a value wrapped
## in `std/isolation`'s `isolate(...)` (a compiler-checked proof of unique
## ownership) may cross, and is `extract`ed back to the plain type inside the
## block.
##
## `isolation` is re-exported so `isolate`/`extract`/`Isolated` are in scope
## wherever `req.blocking` is.

import std/[macros, isolation]
export isolation

proc isIsolatedType(t: NimNode): bool =
  t.kind == nnkBracketExpr and t.len >= 1 and t[0].eqIdent("Isolated")

type Walk = object
  seen: array[bool, seq[NimNode]]   ## by `generic`, whose rules differ, and by
                                    ## symbol: two types may share a name
  isolated: bool          ## look inside Isolated[T] too, which else is allowed
  generic: bool           ## inside a generic object, see reaches

const plainCallConvs = ["nimcall", "cdecl", "inline", "noinline", "stdcall",
  "safecall", "syscall", "fastcall", "thiscall", "noconv", "member"]

proc reaches(w: var Walk, t: NimNode): bool

proc recListReaches(w: var Walk, rl: NimNode): bool =
  ## Walk an object/tuple field list, including variant (`case`) branches.
  for def in rl:
    case def.kind
    of nnkIdentDefs:
      if w.reaches(def[^2]): return true
    of nnkRecCase:
      if w.reaches(def[0][^2]): return true                 # discriminator type
      for i in 1 ..< def.len:                                # of/else branches
        let fields = def[i][^1]                              # one field is bare
        if w.recListReaches(if fields.kind == nnkRecList: fields
                            else: newTree(nnkRecList, fields)): return true
    else: discard
  false

proc reaches(w: var Walk, t: NimNode): bool =
  ## Does type `t` transitively contain a ref / ptr / cstring / pointer / closure?
  ## Unknown shapes fail open (return false) so the guard never rejects a type it
  ## cannot analyse; `Isolated[T]` is treated as an allowed handle.
  ##
  ## Among the fields of a generic object only refs and closures count: a ptr there
  ## is as a rule how a container or a thread-safe handle (`SharedPtr[T]`) is made.
  var n = t
  if n.kind == nnkSym:
    if n in w.seen[w.generic]: return false             # break recursive types
    w.seen[w.generic].add n
    n = n.getTypeImpl
  case n.kind
  of nnkPtrTy:
    # What a handle (WebSocket, Response, LoopHandle) points to: shared memory
    # that is never freed, made for use from other threads.
    return not w.generic and not n[0].eqIdent("LoopCore")
  of nnkRefTy: return true
  of nnkProcTy, nnkIteratorTy:                # a closure, unless it says otherwise
    if n.len > 1 and n[1].kind == nnkPragma:
      for p in n[1]:
        if p.kind in {nnkIdent, nnkSym} and p.strVal in plainCallConvs: return false
    return true
  of nnkBracketExpr:
    if isIsolatedType(n) and not w.isolated: return false
    for i in 1 ..< n.len:                     # seq[T] / array[I,T] / Table[K,V] ...
      if n[i].kind != nnkIntLit and w.reaches(n[i]): return true
    if n in w.seen[w.generic]: return false
    w.seen[w.generic].add n
    let impl = n.getTypeImpl
    if impl.kind in {nnkBracketExpr, nnkSym}: return false      # seq and the like
    let outer = w.generic
    w.generic = true
    result = w.reaches(impl)
    w.generic = outer
  of nnkObjectTy:
    if n[1].kind == nnkOfInherit and w.reaches(n[1][0]): return true
    if n[2].kind == nnkRecList: return w.recListReaches(n[2])
    return false
  of nnkTupleTy: return w.recListReaches(n)
  of nnkTupleConstr:
    for e in n:
      if w.reaches(e): return true
    return false
  of nnkDistinctTy: return w.reaches(n[0])
  of nnkSym: return not w.generic and n.strVal in ["cstring", "pointer"]
  else: return false

macro mayHoldRef*(T: typedesc): bool =
  ## Can `T` hold a ref, one moved in with `isolate(...)` included? Internal.
  var w = Walk(isolated: true)
  newLit(w.reaches(getTypeInst(T)[1]))

template settleRefs*() =
  ## Call on the thread that gives refs away, last thing before another thread can
  ## get at them. Internal.
  ##
  ## ORC keeps the refs that may be part of a cycle in a list per thread, and each
  ## one's place in it with the object. An object that crosses while still listed
  ## is freed by that place out of the other thread's list, which corrupts the one
  ## and leaves the other pointing at freed memory. Being uniquely owned does not
  ## help: building a value drops references as well. A collection empties the
  ## list.
  when defined(gcOrc): GC_runOrc()

template settleRefs*(T: typedesc) =
  ## The same for giving away a `T`.
  when mayHoldRef(T): settleRefs()

macro assertBlockingType*(T: typedesc): untyped =
  ## Compile error if `T` reaches a ref/ptr/closure. Internal (used by prepArg).
  let ty = getTypeInst(T)[1]
  var w: Walk
  if w.reaches(ty):
    error("req.blocking: a value of type '" & ty.repr & "' cannot cross to the " &
          "worker thread -- it (or a field) is a ref/ptr/closure, which would be " &
          "shared, not copied, and racing the loop thread. Pass value data, " &
          "return the result from the block, or move it in with isolate(...).")
  newEmptyNode()

macro assertPostedType*(T: typedesc): untyped =
  ## The same rule for the data of `loop.post`. Internal.
  let ty = getTypeInst(T)[1]
  var w: Walk
  if w.reaches(ty):
    error("loop.post: a value of type '" & ty.repr & "' cannot cross to the " &
          "event loop's thread -- it (or a field) is a ref/ptr/closure, which " &
          "would be shared, not copied. Post value data, or move it in with " &
          "isolate(...).")
  newEmptyNode()

template prepArg*(x: untyped): untyped =
  ## Per-argument preparation for the value tuple that crosses to the worker:
  ## a plain value passes through (after the static check); an `Isolated[T]`
  ## (which must be a `var`) is extracted back to `T`. Internal.
  when x is Isolated:
    extract(x)
  else:
    assertBlockingType(typeof(x))
    x
