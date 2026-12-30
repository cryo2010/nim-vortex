# std/asyncdispatch numbers its futures in debug builds, from one counter that all
# threads increment without care, which ThreadSanitizer reports.
switch("define", "release")
