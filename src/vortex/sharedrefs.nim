## Closures that several threads call at once (#489).
##
## A closure's environment is one ref, and ORC counts refs without atomics. A
## handler that makes a closure for a request (`req.onDisconnect(proc ... = tag)`)
## stores a reference to the environment it captures from, so every loop thread
## increments and decrements that one count. A lost update let it reach zero while
## the handler was in use, and ORC, which lists what may be part of a cycle per
## thread, could put the same environment in the lists of several.
##
## So before the threads start, `share` walks everything that ORC can reach from the
## application's closures, and for each cell it
##
## - adds `lasting` to the count. Lost updates still move it, by one each, but a
##   million a second in the same direction would take thousands of years to bring
##   it to zero;
## - sets `rootIdx` to a place in the list of possible cycles, so ORC takes the cell for
##   listed, and no thread lists it. (Above zero: Nim 2.4 has another use for the rest);
## - replaces the type of an environment (or another object that carries its type) by
##   a copy without a trace hook. A collector stops there, and does not walk what the
##   handlers share, a table under a lock, say, while another thread changes it.
##
## One thing is left: a collection marks what it reaches with a colour in the same
## word as the count, and finding another thread's mark on a shared cell it leaves
## that cell out of its sum. ORC takes a sum equal to the number of edges as proof
## that all it listed is garbage, live closures included. `guardThread` keeps an
## object of enormous count in the thread's list, so the sum never matches and ORC
## looks at each object by itself, which no mark on a shared cell can mislead: only
## a cell whose count falls below zero is ever freed.
##
## Not covered: a ref that ORC does not trace, because its type cannot be part of a
## cycle (a plain `ref object` of strings, say). The walk cannot find those. Reading
## through one is fine; a handler that copies one needs `-d:gcAtomicArc`, which makes
## the count of exactly those refs atomic (docs/guide/handlers.md).
##
## All use of the runtime's internals is here. They are the runtime's own symbols
## (`import system {.all.}`), so a Nim that renames them does not compile this module,
## and tests/test_shared_closures.nim checks what they do. Written for the ORC of Nim
## 2.2.10 and of 2.4.4, whose collector skips cells that have survived some collections.

when defined(gcArc) and not defined(gcAtomicArc):
  {.warning: "vortex: --mm:arc does not count references atomically, so closures " &
             "that run on several event loops can corrupt memory. Use --mm:orc, " &
             "or --mm:atomicArc.".}

when defined(gcOrc):
  import system {.all.}
  import std/[importutils, locks, sets, tables]

  privateAccess(RefHeader)
  privateAccess(GcEnv)
  privateAccess(CellSeq)
  privateAccess(TNimTypeV2)

  const
    weight = 1 shl 56 + 1 shl 41
    lasting = 1 shl 57 + 1 shl 40
      ## In references. Not powers of two: a collection adds up counts, and no
      ## sum of a few million of them may wrap round to a small number.

  type
    Found = object
      desc: PNimTypeV2      ## the cell's own type
      holders: int          ## the references to it that were found
      forGood: bool         ## see `share`
    SharedRefs* = seq[Cell]
      ## What `share` made shared and `unshare` can undo.

    Registry = object
      guard: Lock           ## of the rest
      counts: Table[Cell, int]                  ## what `unshare` puts back
      opaque: Table[PNimTypeV2, PNimTypeV2]     ## a type's copy without trace hook
      origin: Table[PNimTypeV2, PNimTypeV2]     ## and the way back
      passed: seq[PNimTypeV2]                   ## see `walkThrough`

  let reg = createShared(Registry)
    ## On the heap, so that it outlives the module's variables: at the program's exit
    ## there may still be cells that carry one of the type copies.
  initLock reg.guard

  # --- the thread's list of possible cycles -----------------------------------

  type
    Weight = ref object of RootObj
    BellObj = object of RootObj
      self: Bell
    Bell = ref BellObj      ## garbage, so every collection destroys one

  var
    guarded {.threadvar.}: bool
    heavy {.threadvar.}: Weight

  proc hangBell() {.gcsafe, raises: [].}

  proc `=destroy`(b: var BellObj) =
    `=destroy`(b.self)
    if guarded: hangBell()

  proc typeOf(p: pointer): var PNimTypeV2 {.inline.} =
    ## An object that carries its type does so in its first word.
    cast[ptr PNimTypeV2](p)[]

  proc hangBell() =
    ## List `heavy` for the next collection. A collection empties the list before it
    ## destroys what it found, so the bell it destroys can call this.
    let p = cast[pointer](heavy)
    rememberCycle(false, head(p), typeOf(p))
    let bell = Bell()
    bell.self = bell

  proc guardThread*() =
    ## Call on each thread that may hold closures which refer to shared ones: the
    ## loops, the workers, and the one that starts the server. More than once does
    ## no harm.
    if guarded: return
    GC_runOrc()             # an empty list: hangBell cannot start a collection
    heavy = Weight()
    head(cast[pointer](heavy)).rc = weight * rcIncrement
    guarded = true
    hangBell()

  proc unguardThread*() {.gcsafe, raises: [].} =
    ## Collects, and leaves nothing listed, `guardThread` called or not. For a thread
    ## that ends.
    guarded = false
    {.cast(raises: []), cast(gcsafe).}: GC_fullCollect()
    if heavy != nil:
      head(cast[pointer](heavy)).rc = 0
      heavy = nil

  # --- the application's closures ---------------------------------------------

  {.emit: """/*INCLUDESECTION*/
#if defined(__has_feature)
#  if __has_feature(thread_sanitizer)
#    define VORTEX_TSAN 1
#  endif
#elif defined(__SANITIZE_THREAD__)
#  define VORTEX_TSAN 1
#endif
#ifdef VORTEX_TSAN
#  ifdef __cplusplus
extern "C"
#  endif
void AnnotateBenignRaceSized(const char*, int, const volatile void*, unsigned long, const char*);
#  define VORTEX_BENIGN_RACE(p, n) AnnotateBenignRaceSized(__FILE__, __LINE__, p, n, "shared closure")
#else
#  define VORTEX_BENIGN_RACE(p, n) ((void)0)
#endif
""".}
  proc benignRace(p: ptr int, size: csize_t) {.importc: "VORTEX_BENIGN_RACE", nodecl.}
    ## Tells ThreadSanitizer to accept races on this one word, a shared cell's
    ## count. They are harmless: each access is a load or a store of an aligned
    ## word, and what a lost update changes is described at the top.

  proc isShared(cell: Cell): bool {.inline.} = cell.rc shr rcShift > lasting div 2

  proc withoutTrace(desc: PNimTypeV2): PNimTypeV2 =
    result = reg.opaque.getOrDefault(desc)
    if result == nil:
      result = createShared(TNimTypeV2)
      result[] = desc[]
      result.traceImpl = nil
      result.flags = result.flags or acyclicFlag
      reg.opaque[desc] = result
      reg.origin[result] = desc

  proc walk(j: var GcEnv): OrderedTable[Cell, Found] =
    ## Every cell that the slots on the trace stack lead to.
    var seen: HashSet[ptr pointer]       # a slot may be given and also be reached
    while j.traceStack.len > 0:
      let (slot, desc) = j.traceStack.pop()
      if seen.containsOrIncl(slot): continue
      let cell = head(slot[])
      if cell notin result:
        result[cell] = Found(desc: reg.origin.getOrDefault(desc, desc))
        trace(cell, result[cell].desc, j)
      inc result[cell].holders

  proc beginTrace*(): pointer =
    ## Internal, like the next: the generic procs below have no access to the
    ## runtime's private fields.
    let j = createShared(GcEnv)
    init j.traceStack
    j

  proc endTrace*(env: pointer, passThrough: bool) {.gcsafe.} =
    let j = cast[ptr GcEnv](env)
    {.cast(gcsafe).}: withLock reg.guard:
      if passThrough: reg.passed.add j.traceStack.pop()[1]
      elif reg.counts.len > 0:
        for cell in walk(j[]).keys: reg.counts.del cell
    deinit j.traceStack
    deallocShared j

  template traced(x: ref, passThrough: bool) =
    var r = x
    let env = beginTrace()
    `=trace`(r, env)
    endTrace(env, passThrough)

  proc walkThrough*[T](example: ref T) =
    ## Declare a type of vortex's own that `share` goes through and leaves as it is:
    ## no handler ever copies a reference to such an object, and a program that holds
    ## one cannot get at the closures in it, so its holding it says nothing about
    ## those. For a module's top level.
    traced(example, true)

  proc keepShared*[T](x: ref T) =
    ## Call before making new references to closures in an object of such a type. What
    ## is shared of them now stays so for good (see `share`).
    traced(x, false)

  proc keepShared*(env: pointer) =
    ## The same for an environment that the program can get at in such an object at any
    ## time. It is given a reference that `share` does not find.
    if env != nil: head(env).rc = head(env).rc +% rcIncrement

  proc share*(slots, open: openArray[ptr pointer]): SharedRefs =
    ## Make what the environments in `slots` and `open` reach safe to use from many
    ## threads. Call before those threads exist.
    ##
    ## `unshare` puts a cell back as it was, with the count it had. That is right
    ## only if nothing but the closures in `slots` led to it: any other reference may
    ## have been copied since, and the count cannot tell, for it has lost updates.
    ## So these stay shared for good and are never freed: a cell that more references
    ## point to than the walk found (the program has one: a proc's captured variables,
    ## say), one that is shared already, those in `open`, which the program can read,
    ## and whatever such a cell leads to.
    ##
    ## Another server's loops may be running, on cells that this walk reaches. It
    ## goes through those all the same: they may lead to closures made since.
    if not guarded:
      guardThread()
      onThreadDestruction(proc () {.gcsafe, raises: [].} = unguardThread())
    GC_runOrc()             # leaves no cell of this thread listed
    {.cast(gcsafe).}: withLock reg.guard:
      var j: GcEnv
      init j.traceStack
      for slot in slots:
        if slot[] != nil: nimTraceRefDyn(slot, addr j)
      for slot in open:
        if slot[] != nil: nimTraceRefDyn(slot, addr j)
      var found = walk(j)

      proc keep(cell: Cell) =
        if found[cell].forGood or found[cell].desc in reg.passed: return
        found[cell].forGood = true
        trace(cell, found[cell].desc, j)
      for slot in open:
        if slot[] != nil: keep head(slot[])
      for cell, f in found:
        # The count is zero-based. A listed cell is in another thread's list.
        if cell.isShared or cell.rc shr rcShift >= f.holders or cell.rootIdx > 0:
          keep cell
      while j.traceStack.len > 0: keep head(j.traceStack.pop()[0][])
      deinit j.traceStack

      for cell, f in found:
        if f.desc in reg.passed: continue
        if f.forGood: reg.counts.del cell
        if cell.isShared: continue
        if not f.forGood:
          reg.counts[cell] = cell.rc
          result.add cell
        benignRace(addr cell.rc, csize_t(sizeof(cell.rc)))
        cell.rc = cell.rc +% lasting *% rcIncrement
        cell.rootIdx = 1
        let p = cell +! sizeof(RefHeader)
        if typeOf(p) == f.desc: typeOf(p) = withoutTrace(f.desc)

  proc unshare*(refs: var SharedRefs) =
    ## Undo `share`, once no thread that it was for exists any more. The cells are
    ## then freed like any other.
    {.cast(gcsafe).}: withLock reg.guard:
      for cell in refs:
        var count: int
        if not reg.counts.pop(cell, count): continue     # to be kept, since
        cell.rc = count
        cell.rootIdx = 0
        let p = cell +! sizeof(RefHeader)
        typeOf(p) = reg.origin.getOrDefault(typeOf(p), typeOf(p))
    refs.setLen 0

else:
  # Nothing to do with --mm:atomicArc and --mm:yrc, which count atomically.
  type SharedRefs* = seq[pointer]
  proc walkThrough*[T](example: ref T) = discard
  proc guardThread*() = discard
  proc unguardThread*() = discard
  proc keepShared*[T](x: ref T) = discard
  proc keepShared*(env: pointer) = discard
  proc share*(slots, open: openArray[ptr pointer]): SharedRefs = discard
  proc unshare*(refs: var SharedRefs) = discard
