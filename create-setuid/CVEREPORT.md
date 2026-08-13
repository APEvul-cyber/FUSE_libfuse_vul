# libfuse passthrough_ll: FUSE_CREATE keeps S_ISUID

**Affected:** libfuse `example/passthrough_ll.c` `lo_create()`. Daemon as root + `allow_other`.
**CWE:** CWE-269

`openat(..., mode)` uses the FUSE `mode` as-is. `main()` calls `umask(0)`. An unprivileged `open(..., 04711)` creates a setuid-root file on the backing store. Without `nosuid`, exec is root.

Example code, but it is the documented passthrough.

## Reproduce

See `poc_create_mode_setuid.sh`.

**Fix:** `mode &= ~047000` (or at least drop S_ISUID/S_ISGID) before `openat`.