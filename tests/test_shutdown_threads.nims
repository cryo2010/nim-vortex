# Freed memory goes back to the system instead of the thread-local heap.
switch("define", "useMalloc")
# For a signal between two steps of a TLS reload, see serverstate.useTls.
switch("define", "vortexTestTlsStep")
