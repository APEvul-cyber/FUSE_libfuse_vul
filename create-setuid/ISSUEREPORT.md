# passthrough_ll: CREATE mode can set setuid-root on the backing file

`lo_create()` passes FUSE `mode` to `openat`. With umask 0 and a root daemon, `04711` becomes a setuid-root file.

Please strip S_ISUID/S_ISGID (or document `nosuid` as required).

PoC: `poc_create_mode_setuid.sh`.