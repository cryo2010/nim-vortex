## A multi-tenant order API.
##
##   orders serve       run a replica until SIGTERM or SIGINT
##   orders migrate     bring the schema up to date and exit
##   orders probe URL   print what a GET answers, exit 0 if it is a 200 (health check)

import std/[atomics, os, posix, strutils, times]
from std/httpclient import newHttpClient, get, code, body
import vortex
import api, db, jsonlog, metrics, migrate, observe, secrets, settings

var
  public: Vortex                ## the API; set before the admin listener starts
  instance: string
  pageBytes = sysconf(SC_PAGESIZE)
  startedAt = epochTime().int

proc residentBytes(): int64 =
  try: readFile("/proc/self/statm").splitWhitespace()[1].parseInt * pageBytes
  except IOError: 0             # not Linux

proc readyz(req: Request, res: Response) {.gcsafe.} =
  # The database is left out on purpose. All replicas share it: were they all "not
  # ready" while it is away, clients would get refused connections, not a 503.
  var draining: bool
  {.cast(gcsafe).}: draining = public.isDraining
  if draining: res.send(Http503, "draining\n")
  else: res.send(Http200, "ready\n")

proc metricsPage(req: Request, res: Response) {.gcsafe.} =
  var e: Exposition
  # Read first: counters read after a `drained` of 1 are final.
  let final = drained.load()
  e.addCounters()
  {.cast(gcsafe).}:
    let pool = public.workerStats
    e.one("orders_workers", "gauge", "Worker threads.", pool.workers)
    e.one("orders_workers_busy", "gauge", "Workers running a request.", pool.busy)
    e.one("orders_worker_queue", "gauge", "Requests waiting for a worker.", pool.queued)
    e.one("orders_shed_total", "counter", "Requests refused because the queue was full.",
          pool.shed)
    e.one("orders_draining", "gauge", "1 once a stop was requested.",
          int64(public.isDraining))
    e.text.add "# HELP orders_instance_info This process.\n" &
      "# TYPE orders_instance_info gauge\norders_instance_info{instance=\"" &
      instance & "\"} 1\n"
  e.one("orders_drained", "gauge", "1 once the last request is counted.", int64(final))
  e.one("orders_log_lines_dropped_total", "counter",
        "Log lines lost because stdout was too slow.", droppedLines())
  e.one("process_resident_memory_bytes", "gauge", "Resident memory.", residentBytes())
  e.one("process_start_time_seconds", "gauge", "Start time.", startedAt)
  res.send(Http200, e.text, @[("Content-Type", "text/plain; version=0.0.4")])

proc openDb(worker: int) {.nimcall, gcsafe.} =
  # Raising fails the start: a replica that cannot reach its database is not put
  # into service. Later, a lost connection is replaced when it is next needed.
  let s = loadSettings()
  connect(s.databaseUrl, s.dbTimeoutMs)

proc closeDb(worker: int) {.nimcall, gcsafe.} = disconnect()

proc serve() =
  let s = loadSettings()
  instance = getEnv("HOSTNAME", "local") & "-" & randomHex(4)
  # Set before the first thread starts: every thread inherits it, so a signal that
  # comes at any time from here on waits for the sigwait below.
  var signals, before: Sigset
  discard sigemptyset(signals)
  discard sigaddset(signals, SIGTERM)
  discard sigaddset(signals, SIGINT)
  discard pthread_sigmask(SIG_BLOCK, signals, before)
  signal(SIGPIPE, SIG_IGN)
  startLog()

  public = newApi(s).start(s.port, config = initVortexConfig(
    certFile = s.certFile, keyFile = s.keyFile,
    http3 = false,              # a TCP proxy does not carry QUIC
    proxyProtocol = if s.trustedProxies.len > 0: ProxyProtocol.Require
                    else: ProxyProtocol.Disabled,
    trustedProxies = s.trustedProxies,
    numThreads = s.loops,
    workerThreads = s.workers, maxBlockingQueue = s.queue,
    onWorkerStart = openDb, onWorkerStop = closeDb,
    maxBodySize = 32 * 1024,
    headerTimeout = 5, bodyTimeout = 15, keepAliveTimeout = 60,
    securityHeaders = true, serverHeader = "",
    drainDelay = s.drainDelay, shutdownGrace = s.shutdownGrace,
    onComplete = onComplete, onError = onError))

  var adminApp = newVortex()
  adminApp.get("/healthz", healthz)
  adminApp.get("/readyz", readyz)
  adminApp.get("/metrics", metricsPage)
  let admin = adminApp.start(s.adminPort, config = initVortexConfig(
    numThreads = 1, workerThreads = 1, serverHeader = "", shutdownGrace = 1))

  var f: Fields
  f.add "instance", instance
  f.add "port", public.port.int
  f.add "admin_port", admin.port.int
  log "started", f

  var sig: cint
  discard sigwait(signals, sig)
  log "draining", f
  public.close()                # serves on for drainDelay, then drains
  drained.store(true)
  sleep(s.metricsLinger * 1000) # for a last scrape of the final counts
  admin.close()
  log "stopped", f
  stopLog()

proc main() =
  try:
    case (if paramCount() > 0: paramStr(1) else: "")
    of "serve": serve()
    of "migrate": migrate()
    of "probe":
      let client = newHttpClient(timeout = 2000)
      let answer = client.get(paramStr(2))
      stdout.write answer.body
      quit(if answer.code == Http200: 0 else: 1)
    else: quit("usage: orders serve | migrate | probe URL", 2)
  except CatchableError as e:
    quit("orders: " & e.msg, 1)

main()
