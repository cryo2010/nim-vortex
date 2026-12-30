# std/asyncdispatch numbers its futures in debug builds, from one counter that all
# threads increment without care, which ThreadSanitizer reports. Not under UBSan: with
# GCC 16.2 on x86_64 it stops any release build in Nim's own start-up code.
if getEnv("NIM_SANITIZE").len == 0:
  switch("define", "release")
