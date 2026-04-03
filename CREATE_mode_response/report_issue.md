# passthrough_ll: lo_create() does not strip S_ISUID/S_ISGID from user-supplied mode

`lo_create()` in `example/passthrough_ll.c` forwards the `mode` parameter from `FUSE_CREATE` directly to `openat()` without stripping `S_ISUID` or `S_ISGID`. When the daemon runs as root, this allows an unprivileged user to create setuid-root files on the backing store, leading to local privilege escalation.

The daemon also calls `umask(0)` in `main()`, so no bits are masked by the process umask.

## Steps to Reproduce

1. Build `passthrough_ll` from the libfuse examples.
2. Start as root:
   ```bash
   mkdir -p /tmp/backing /mnt/fuse
   ./passthrough_ll -o allow_other -o source=/tmp/backing /mnt/fuse
   ```
3. As an unprivileged user (uid 1000):
   ```bash
   python3 -c "
   import os
   fd = os.open('/mnt/fuse/test', os.O_CREAT | os.O_WRONLY | os.O_EXCL, 0o4711)
   os.close(fd)
   "
   ```
4. Inspect the backing store file:
   ```bash
   stat /tmp/backing/test
   ```

## Expected Behavior

`S_ISUID` and `S_ISGID` bits should be stripped from the mode for non-root callers before creating the backing file. This is consistent with how native filesystems handle setuid — the bit is only meaningful when the file owner matches the caller, and in this case the file is owned by root, not the caller.

## Actual Behavior

The backing store file is created with `mode=04711`, `uid=0`, `gid=0`. The `S_ISUID` bit is preserved on a root-owned file. On a mount without `nosuid`, executing this file grants root privileges.

## Affected Code

`example/passthrough_ll.c`, function `lo_create()`:

```c
fd = openat(lo_fd(req, parent), name,
            (fi->flags | O_CREAT) & ~O_NOFOLLOW, mode);
```

`mode` is used verbatim from `fuse_create_in.mode` with no sanitization.

## Suggested Fix

Strip `S_ISUID` and `S_ISGID` before the `openat()` call:

```c
mode &= ~(S_ISUID | S_ISGID);
fd = openat(lo_fd(req, parent), name,
            (fi->flags | O_CREAT) & ~O_NOFOLLOW, mode);
```

As the reference implementation that many FUSE daemons are modeled on, adding this sanitization would help prevent the same issue from being replicated in downstream projects.

---

**Full PoC and scripts**: [GitHub Repository](https://github.com/APEvul-cyber/FUSE_libfuse_vul/tree/main/CREATE_mode_response)
