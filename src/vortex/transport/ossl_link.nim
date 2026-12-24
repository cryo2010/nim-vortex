## How a TLS build finds OpenSSL and the HTTP/3 stack (ngtcp2 + nghttp3), at
## build time and at run time, with nothing in the program's own config: every
## module that reaches OpenSSL imports this one, and the flags it adds apply to
## any program that imports vortex.
##
## One OpenSSL. vortex hands its SSL objects to ngtcp2's crypto library
## (libngtcp2_crypto_ossl), so both must use the same libssl, or QUIC TLS state
## crosses between two OpenSSLs. The OpenSSL to compile and link against is
## therefore the one that library was linked against, not merely the first one
## pkg-config finds. On macOS that is read from the dylib itself (`otool -L`):
## Homebrew's current libngtcp2 links openssl@4, while an older bottle or a
## from-source build may link the keg-only openssl@3, and a Mac can have both.
## That OpenSSL's pkgconfig directory goes first on pkg-config's search path.
## Elsewhere the distro (or the user's PKG_CONFIG_PATH) has one OpenSSL.
##
## Build time. The compile and link flags come from pkg-config, so headers and
## libraries are found wherever the platform keeps them: clang does not search
## Homebrew's include directory, and the OpenSSL 3 kegs (Homebrew's openssl@3,
## MacPorts' libexec/openssl3) are added after everything else on pkg-config's
## path so an ngtcp2 built against one resolves its `Requires`. Without
## pkg-config at all, or when it cannot resolve the packages, the build falls
## back to bare `-l` flags, which is enough where everything sits in the system
## directories, plus on macOS the include and lib directories of the Homebrew
## formulae (ngtcp2's own OpenSSL first) and of MacPorts that exist.
## `-d:vortexNoPkgConfig` skips pkg-config and uses that fallback, for a cross
## build, where the build host's pkg-config would describe the wrong machine.
##
## Run time. OpenSSL is linked, not dlopened. Library directories outside the
## system's own (an OpenSSL 3.5 built into /opt, a from-source ngtcp2 in
## /usr/local) are recorded as rpaths, so the program runs without
## LD_LIBRARY_PATH. On macOS the OpenSSL 3 kegs are recorded as well. vortex's
## own libraries do not need them (Homebrew's install names are absolute), but
## Nim's std/openssl, which a program built with `-d:ssl` also loads, dlopens
## libssl 3 by bare name and would otherwise bind Apple's LibreSSL. When
## vortex links OpenSSL 4, which std/openssl does not look for by name, the two
## are separate libraries in one process, and that is safe: they never share
## objects. A directory that does not exist is skipped at run time.
##
## `-d:vortexNoOpenSSLRpath` leaves the rpaths out (for a program that bundles
## its own OpenSSL or sets its own rpaths).

{.used.}   # imported for its link flags alone

import std/[os, strutils]

proc brewPrefixes(): seq[string] {.compileTime.} =
  let brew = getEnv("HOMEBREW_PREFIX")
  if brew.len > 0: result.add brew
  for p in ["/opt/homebrew", "/usr/local"]:
    if p notin result: result.add p

proc linkedOpenSslDir(dylib: string): string {.compileTime.} =
  ## macOS: the directory of the libssl `dylib` was linked against, from its
  ## load commands; "" if it links none by an absolute path.
  when defined(macosx):
    if not fileExists(dylib): return ""
    let (o, code) = gorgeEx("otool -L " & quoteShell(dylib))
    if code != 0: return ""
    for line in o.splitLines()[1 .. ^1]:
      let path = line.strip().split(' ')[0]
      if path.isAbsolute and path.extractFilename.startsWith("libssl.") and
         fileExists(path):
        return path.parentDir

proc rawPkgConfig(path, args: string): tuple[output: string, exitCode: int]
    {.compileTime.} =
  result = gorgeEx("PKG_CONFIG_PATH=" & quoteShell(path) & " pkg-config " & args)
  result.output = result.output.strip()

proc searchPath(): string {.compileTime.} =
  ## PKG_CONFIG_PATH for every query: ngtcp2's own OpenSSL first (macOS), then
  ## the user's, then the OpenSSL 3 kegs that exist.
  var dirs: seq[string]
  for d in getEnv("PKG_CONFIG_PATH").split(':'):
    if d.len > 0: dirs.add d
  when defined(macosx):
    var kegs: seq[string]
    for p in brewPrefixes(): kegs.add p / "opt/openssl@3/lib/pkgconfig"
    kegs.add "/opt/local/libexec/openssl3/lib/pkgconfig"
    for d in kegs:
      if dirExists(d) and d notin dirs: dirs.add d
    let (libdir, code) = rawPkgConfig(dirs.join(":"),
                                      "--variable=libdir libngtcp2_crypto_ossl")
    if code == 0:
      let ossl = linkedOpenSslDir(libdir / "libngtcp2_crypto_ossl.dylib")
      if ossl.len > 0 and dirExists(ossl / "pkgconfig"):
        let pc = ossl / "pkgconfig"
        if pc in dirs: dirs.delete dirs.find(pc)
        dirs.insert pc, 0
  dirs.join(":")

const pkgSearchPath = searchPath()

proc vortexPkgConfig*(args: string): tuple[output: string, exitCode: int]
    {.compileTime.} =
  ## `pkg-config <args>` on the search path above. Exit code 127 means no
  ## pkg-config on PATH.
  rawPkgConfig(pkgSearchPath, args)

const h3Pkgs = "libngtcp2 libngtcp2_crypto_ossl libnghttp3 libssl libcrypto"

proc kegFlags(): tuple[cflags, libs: string] {.compileTime.} =
  ## macOS without pkg-config: the include and lib directories of the Homebrew
  ## formulae (first prefix that has each; for OpenSSL, the one libngtcp2 links)
  ## and of MacPorts, where they exist.
  when defined(macosx):
    var dirs: seq[string]
    for f in ["libngtcp2", "libnghttp3"]:
      for p in brewPrefixes():
        if dirExists(p / "opt" / f / "lib"):
          dirs.add p / "opt" / f
          break
    var ossl = ""
    for d in dirs:
      let l = linkedOpenSslDir(d / "lib/libngtcp2_crypto_ossl.dylib")
      if l.len > 0: ossl = l.parentDir
    if ossl.len == 0:
      for p in brewPrefixes():
        if dirExists(p / "opt/openssl@3/lib"):
          ossl = p / "opt/openssl@3"
          break
    if ossl.len > 0: dirs.insert ossl, 0
    for d in ["/opt/local/libexec/openssl3", "/opt/local"]:
      if dirExists(d / "lib"): dirs.add d
    for d in dirs:
      if '\'' in d: continue
      if dirExists(d / "include"): result.cflags.add " -I'" & d / "include" & "'"
      result.libs.add " -L'" & d / "lib" & "'"
    result.cflags = result.cflags.strip()
    result.libs = result.libs.strip()

proc pkgFlags(pkgs, fallback: string): tuple[cflags, libs: string]
    {.compileTime.} =
  var libs: tuple[output: string, exitCode: int]
  when not defined(vortexNoPkgConfig):
    let cflags = vortexPkgConfig("--cflags " & pkgs)
    libs = vortexPkgConfig("--libs " & pkgs)
    if cflags.exitCode == 0 and libs.exitCode == 0:
      return (cflags.output, libs.output)
  else:
    libs.exitCode = 127
  let keg = kegFlags()
  result = (keg.cflags, (keg.libs & " " & fallback).strip())
  # A {.warning.} here would fire whether or not this branch runs.
  if libs.exitCode != 127:
    echo "vortex: Warning: pkg-config could not resolve " & pkgs &
         ", linking with `" & result.libs & "`. vortex needs OpenSSL >= 3.5 " &
         "and ngtcp2 (with its OpenSSL crypto library) + nghttp3; set " &
         "PKG_CONFIG_PATH if they are installed outside the default prefix. " &
         "pkg-config said:\n" & libs.output
  elif defined(macosx) and keg.libs.len == 0:
    echo "vortex: Warning: no pkg-config and no Homebrew or MacPorts ngtcp2 " &
         "found; `brew install libngtcp2 libnghttp3`"

const
  h3Flags = pkgFlags(h3Pkgs, "-lngtcp2 -lngtcp2_crypto_ossl -lnghttp3 -lssl -lcrypto")
  # Nim links with the C++ driver once a .cpp is compiled in; on macOS that is
  # clang++, which adds libc++ itself (a second -lc++ makes ld warn).
  cxxRuntime = when defined(macosx): "" else: " -lstdc++"
  vortexH3Cflags* = h3Flags.cflags
    ## Compile flags for the ngtcp2, nghttp3 and OpenSSL headers. This module
    ## already passes them; exported for diagnostics.
  vortexH3Libs* = h3Flags.libs & cxxRuntime
    ## Link flags for OpenSSL, the HTTP/3 stack and the C++ runtime the shim
    ## needs. This module already passes them, once: a second copy makes
    ## Apple's linker warn about duplicate libraries.

proc systemLibDir(dir: string): bool {.compileTime.} =
  ## Directories the loader searches anyway, or that hold far more than
  ## OpenSSL: an rpath serves every bare-name dlopen in the process, so
  ## `/opt/homebrew/lib` would redirect zlib and friends too.
  let d = dir.strip(leading = false, chars = {'/'})
  when defined(macosx):
    d in ["/usr/lib", "/usr/local/lib", "/opt/homebrew/lib", "/opt/local/lib"]
  else:
    d.startsWith("/lib") or d.startsWith("/usr/lib")

proc pkgLibDir(pkg: string): string {.compileTime.} =
  let (output, code) = vortexPkgConfig("--variable=libdir " & pkg)
  result = if code == 0: output else: ""
  when defined(macosx):
    # Homebrew's .pc files name the versioned keg (<prefix>/Cellar/<f>/<v>/lib),
    # which `brew upgrade` deletes; <prefix>/opt/<f> is the stable link to it.
    let i = result.find("/Cellar/")
    if i >= 0:
      let parts = result[i + "/Cellar/".len .. ^1].split('/')
      if parts.len >= 2:
        result = result[0 ..< i] & "/opt/" & parts[0] &
                 (if parts.len > 2: "/" & parts[2 .. ^1].join("/") else: "")

proc rpathFlags(): string {.compileTime.} =
  var dirs: seq[string]
  proc keep(dirs: var seq[string]; dir: string) =
    # A quote would end the shell word the flag is passed in, and a comma
    # would split the -Wl, argument.
    let d = dir.strip()
    if d.len > 0 and d.isAbsolute and '\'' notin d and ',' notin d and
       d notin dirs and not systemLibDir(d):
      dirs.add d
  # libssl first: if it is OpenSSL 3, it is the copy std/openssl should dlopen.
  when not defined(vortexNoPkgConfig):
    for pkg in ["libssl", "libcrypto", "libngtcp2_crypto_ossl", "libngtcp2",
                "libnghttp3"]:
      dirs.keep pkgLibDir(pkg)
  when defined(macosx):
    let brew = getEnv("HOMEBREW_PREFIX")
    if brew.len > 0: dirs.keep brew / "opt/openssl@3/lib"
    # dyld skips a library of the wrong architecture, so both Homebrew
    # prefixes are listed on both CPUs (Rosetta, universal builds).
    when defined(arm64):
      dirs.keep "/opt/homebrew/opt/openssl@3/lib"
      dirs.keep "/usr/local/opt/openssl@3/lib"
    else:
      dirs.keep "/usr/local/opt/openssl@3/lib"
      dirs.keep "/opt/homebrew/opt/openssl@3/lib"
    dirs.keep "/opt/local/libexec/openssl3/lib"
  for d in dirs:
    result.add " -Wl,-rpath,'" & d & "'"

const vortexOpenSslRpaths* =
  when defined(vortexNoOpenSSLRpath) or not (defined(macosx) or defined(linux)): ""
  else: rpathFlags()
  ## The rpath linker flags this module adds (exported for tests and diagnostics).

# Every TLS build links the HTTP/3 stack (http3/ngtcp2/backend), so one set of
# flags serves the TLS bindings, EVP hashing and the shim alike.
when vortexH3Cflags.len > 0:
  {.passC: vortexH3Cflags.}
{.passL: vortexH3Libs.}
when vortexOpenSslRpaths.len > 0:
  {.passL: vortexOpenSslRpaths.}
