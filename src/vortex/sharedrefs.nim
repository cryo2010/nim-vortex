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
## - puts a hook before the trace proc of the cell's type, which lets no collector into
##   a shared cell. What handlers share, a table under a lock, say, is changed by one
##   thread while another collects.
##
## A shared cell stays so for the life of the process. A count that has lost updates
## says nothing, and only the handlers know what they made of a reference: gave it to
## a thread that outlives the server, or put another in its place. (#489)
##
## One thing is left: a collection marks what it reaches with a colour in the same
## word as the count, and finding another thread's mark on a shared cell it leaves
## that cell out of its sum. ORC takes a sum equal to the number of edges as proof
## that all it listed is garbage, live closures included. `guardThread` keeps an
## object of enormous count in the thread's list, so the sum never matches and ORC
## looks at each object by itself, which no mark on a shared cell can mislead: only
## a cell whose count falls below zero is ever freed.
##
## Not covered:
##
## - What handlers store in shared state later: a closure or ref that one loop made and
##   another copies has an ordinary count (docs/guide/handlers.md says what to do).
## - A ref that ORC does not trace, because its type cannot be part of a cycle (a plain
##   `ref object` of strings, say). The walk cannot find those. Reading through one is
##   fine; a handler that copies one needs `--mm:atomicArc`, or `-d:gcAtomicArc` after
##   `--mm:orc`, which makes the count of exactly those refs atomic.
## - What is behind such a ref, or in a seq or table whose elements cannot be part of a
##   cycle *of their own*, though its type can: a `Node = ref object` with a `next: Node`
##   in a `Table[string, Node]`. ORC has no need to go there, and `-d:gcAtomicArc` does
##   not make those counts atomic. Only an inheritable type and a closure are traced
##   wherever they are, since anything may derive from the one and be in the other. (#489)
## - Globals, which no closure captures.
## - A collection on a thread that never called `guardThread`, one of the application's
##   own that copies closures it got from a handler.
##
## All use of the runtime's internals is here. They are the runtime's own symbols
## (`import system {.all.}`), so a Nim that renames them does not compile this module,
## and tests/test_shared_closures.nim checks what they do. Written for the ORC of Nim
## 2.2.10 and of 2.4.4, whose collector skips cells that have survived some collections.

when not defined(gcDestructors) and not defined(nimdoc):
  # The connections live in memory that loops and workers share. The collector of refc
  # does not look there, so a release build crashed at its first requests (#523).
  {.error: "vortex: this memory manager frees what the event loops still use. " &
           "Use --mm:orc (the default), or --mm:atomicArc.".}

when defined(gcArc) and not defined(gcAtomicArc):
  {.warning: "vortex: --mm:arc does not count references atomically, so closures " &
             "that run on several event loops can corrupt memory. Use --mm:orc, " &
             "or --mm:atomicArc.".}

when defined(gcOrc) and not defined(gcAtomicArc):
  # Nim 2.4 forgets the define when an --mm:orc comes after it (#489). That a .nims
  # file had it cannot be seen here.
  import std/[compilesettings, strutils]
  const commandLine = querySetting(SingleValueSetting.commandLine).normalize
  when "-d:gcatomicarc" in commandLine or "-define:gcatomicarc" in commandLine:
    {.warning: "vortex: -d:gcAtomicArc has no effect, for this Nim resets it at the " &
               "--mm:orc that follows. Put it after --mm:orc, or use --mm:atomicArc.".}

when defined(gcOrc) and sizeof(int) < 8:
  {.error: "vortex: with --mm:orc the event loops need 64 bit reference counts. Use " &
           "--mm:atomicArc on this 32 bit target.".}

when defined(gcOrc):
  import system {.all.}
  import std/[importutils, locks, macros, sets, tables]
  import ./oplog

  privateAccess(RefHeader)
  privateAccess(GcEnv)
  privateAccess(CellSeq)
  privateAccess(TNimTypeV2)

  const
    maxUntyped = 256        ## see `hookType`
    weight = 1 shl 56 + 1 shl 41
    lasting = 1 shl 57 + 1 shl 40
      ## In references. Not powers of two: a collection adds up counts, and no
      ## sum of a few million of them may wrap round to a small number.

  type
    TypeMap = object
      ## Open addressing, at most half full. Read without the lock.
      mask: int
      smaller: ptr TypeMap          ## what it replaced: a thread may still read that
      entries: UncheckedArray[tuple[desc: PNimTypeV2, tracer: pointer]]

    Registry = object
      guard: Lock                   ## of the rest, `typed` and `untyped` for writing
      tracers: Table[PNimTypeV2, pointer]  ## the trace procs of the types with a hook
      typed: ptr TypeMap            ## the same for the hooks, by kind of type
      untyped: array[maxUntyped, pointer]
      untypedLen: int
      own: HashSet[PNimTypeV2]      ## see `walkThrough`
      kept: seq[pointer]            ## what was shared first, for leak checkers
      cells: int                    ## how many are shared

  let reg = createShared(Registry)
    ## On the heap, so that it outlives the module's variables: hooks may still run at
    ## the program's exit.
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
  proc benignRace(p: pointer, size: csize_t) {.importc: "VORTEX_BENIGN_RACE", nodecl.}
    ## Tells ThreadSanitizer to accept races on this one word: a shared cell's
    ## count. They are harmless: each access is a load or a store of an aligned
    ## word, and what a lost update changes is described at the top.

  proc isShared(cell: Cell): bool {.inline.} = cell.rc shr rcShift > lasting div 2

  # --- the hooks before trace procs --------------------------------------------

  proc slotOf(m: ptr TypeMap, desc: PNimTypeV2): int =
    ## Where `desc` is, or where it belongs.
    result = (cast[int](desc) shr 4) and m.mask
    while true:
      let there = atomicLoadN(addr m.entries[result].desc, ATOMIC_ACQUIRE)
      if there == desc or there == nil: return
      result = (result + 1) and m.mask

  {.push stackTrace: off.}
  proc typedHook(p, env: pointer) {.nimcall, gcsafe, raises: [].} =
    ## For every type whose objects carry it.
    if head(p).isShared: return
    let desc = typeOf(p)
    var tracer: pointer
    while tracer == nil:            # nil: this thread saw the hook before the entry,
      let m = atomicLoadN(addr reg.typed, ATOMIC_ACQUIRE)
      let i = m.slotOf(desc)        # or no entry yet in a slot that is another type's
      if atomicLoadN(addr m.entries[i].desc, ATOMIC_ACQUIRE) == desc:
        tracer = m.entries[i].tracer
    cast[TraceProc](tracer)(p, env)

  proc untypedHook[i: static int](p, env: pointer) {.nimcall, gcsafe, raises: [].} =
    ## An object without its type does not say which it is, so each type needs a proc.
    if head(p).isShared: return
    var tracer: pointer
    while tracer == nil: tracer = atomicLoadN(addr reg.untyped[i], ATOMIC_ACQUIRE)
    cast[TraceProc](tracer)(p, env)
  {.pop.}

  macro allUntypedHooks(): untyped =
    result = newNimNode(nnkBracket)
    for i in 0 ..< maxUntyped:
      result.add newTree(nnkBracketExpr, ident"untypedHook", newLit(i))
  let untypedHooks = allUntypedHooks()

  proc addTyped(desc: PNimTypeV2, tracer: pointer) =
    proc put(m: ptr TypeMap, desc: PNimTypeV2, tracer: pointer) =
      let i = m.slotOf(desc)
      m.entries[i].tracer = tracer
      atomicStoreN(addr m.entries[i].desc, desc, ATOMIC_RELEASE)
    if reg.typed == nil or 2 * reg.tracers.len > reg.typed.mask:
      let len = if reg.typed == nil: 64 else: 2 * (reg.typed.mask + 1)
      let bigger = cast[ptr TypeMap](allocShared0(
        sizeof(TypeMap) + len * sizeof(reg.typed.entries[0])))
      bigger.mask = len - 1
      bigger.smaller = reg.typed
      if reg.typed != nil:
        for i in 0 .. reg.typed.mask:
          let (desc, tracer) = reg.typed.entries[i]
          if desc != nil: bigger.put(desc, tracer)
      atomicStoreN(addr reg.typed, bigger, ATOMIC_RELEASE)
    reg.typed.put(desc, tracer)

  proc hookType(desc: PNimTypeV2, p: pointer) =
    ## Keep collectors out of the shared objects of a type, of which `p` is one.
    if desc.traceImpl == nil or desc in reg.tracers: return
    let tracer = cast[pointer](desc.traceImpl)
    var hook = typedHook
    if typeOf(p) != desc:
      if reg.untypedLen == maxUntyped:
        opLog "handlers capture objects of more than " & $maxUntyped &
          " types that can be part of a cycle; collections walk those of the rest"
        reg.tracers[desc] = tracer
        return
      hook = untypedHooks[reg.untypedLen]
      atomicStoreN(addr reg.untyped[reg.untypedLen], tracer, ATOMIC_RELEASE)
      inc reg.untypedLen
    else: addTyped(desc, tracer)
    reg.tracers[desc] = tracer
    let word = cast[ptr pointer](addr desc.traceImpl)
    benignRace(word, csize_t(sizeof(pointer)))   # a collector may read it, old or new
    atomicStoreN(word, cast[pointer](hook), ATOMIC_RELEASE)

  # --- the walk ------------------------------------------------------------------

  proc spread(j: var GcEnv) =
    ## Share what the slots on the trace stack lead to. A cell that is shared already
    ## is not entered: another server's loops may be changing it. One of vortex's own
    ## types is, since routes may have been added to it.
    var again: HashSet[Cell]
    while j.traceStack.len > 0:
      let (slot, desc) = j.traceStack.pop()
      let p = slot[]
      let cell = head(p)
      let known = cell.isShared
      if known and (desc notin reg.own or again.containsOrIncl(cell)): continue
      hookType(desc, p)
      let tracer = reg.tracers.getOrDefault(desc)
      if tracer != nil: cast[TraceProc](tracer)(p, addr j)
      if known: continue
      benignRace(addr cell.rc, csize_t(sizeof(cell.rc)))
      cell.rc = cell.rc +% lasting *% rcIncrement
      cell.rootIdx = 1
      inc reg.cells

  proc prepare() =
    if not guarded:
      guardThread()
      onThreadDestruction(proc () {.gcsafe, raises: [].} = unguardThread())
    GC_runOrc()             # leaves no cell of this thread listed

  proc share*(slots: openArray[ptr pointer]) =
    ## Make what the environments in `slots` reach safe to use from many threads, for
    ## good. Call before threads use them. What is shared already costs nothing.
    prepare()
    {.cast(gcsafe).}: withLock reg.guard:
      var j: GcEnv
      init j.traceStack
      for slot in slots:
        if slot[] == nil or head(slot[]).isShared: continue
        reg.kept.add slot[]
        nimTraceRefDyn(slot, addr j)
      spread j
      deinit j.traceStack

  proc beginTrace*(): pointer =
    ## Internal, like the next three: the generic procs below have no access to the
    ## runtime's private fields.
    let j = createShared(GcEnv)
    init j.traceStack
    j

  proc dropTrace*(env: pointer) =
    deinit cast[ptr GcEnv](env).traceStack
    deallocShared env

  proc endTrace*(env: pointer, declare: bool) {.gcsafe.} =
    let j = cast[ptr GcEnv](env)
    if not declare: prepare()
    {.cast(gcsafe).}: withLock reg.guard:
      if declare: reg.own.incl j.traceStack.pop()[1]
      else: spread j[]
    dropTrace env

  proc sharedCells*(): int =
    ## For the tests.
    withLock reg.guard: result = reg.cells

  proc isSharedRef*(p: pointer): bool = p != nil and head(p).isShared

  template traced(x: ref, declare: bool) =
    var r = x
    let env = beginTrace()
    `=trace`(r, env)
    endTrace(env, declare)

  proc walkThrough*[T](example: ref T) =
    ## Declare a type of vortex's own that no handler changes, so that `share` can go
    ## through objects of it that are shared already. For a module's top level.
    traced(example, true)

  proc shareAdded*[T](x: ref T) =
    ## Call after adding closures to an object of such a type: if the object is shared,
    ## they are too from now on.
    if isSharedRef(cast[pointer](x)): traced(x, false)

else:
  # Nothing to do with --mm:atomicArc and --mm:yrc, which count atomically.
  proc walkThrough*[T](example: ref T) = discard
  proc shareAdded*[T](x: ref T) = discard
  proc guardThread*() = discard
  proc unguardThread*() = discard
  proc share*(slots: openArray[ptr pointer]) = discard
