# Quirks / Adaptations

## layout

The tree is split the same way as the main branch's `kernel/`:

- `core/` — module entry: `core/init.c` is the single translation unit;
  `core/unity.h` lists every included source in build order, `core/boot.c`
  holds feature registration and build info, and `core/module.c` holds the
  LKM entry plus module metadata.
- `include/` — shared headers (`arch.h`, `klog.h`, `ksu.h`, `util.h`,
  `prelude.h`); `include/uapi` is a symlink to the repo-root `uapi/`.
- `compat/` — backported kernel headers for old kernels.
- `external/` — vendored third-party code (`chibihash64.h`).
- `hook/` — hooking: `lsm/` strategies (`common.h` holds the shared handlers,
  each backend only installs), `arm/` + `arm64/` arch backends,
  shared `kprobes.h`, `syscall_table.h`, `vmap_patch.h`, `setuid_hook.c`.
- `infra/` — generic plumbing (event queue, file wrapper, mount ns, kallsyms).
- `feature/` — user-visible features and their toggles.
- `manager/`, `policy/` — manager identity/app signing, allowlist and profiles.
- `preinit/` — first-stage runner and its embedded blob.
- `runtime/` — boot events and ksud integration.
- `selinux/` — policy loading, rules and inode handling.
- `sulog/` — event log plus the ring buffer used by sucompat.
- `supercall/` — syscall entry, permission checks, dispatch, legacy toolkit.
- `extension/` — optional extensions (kpm, susfs, spoofing).
- `legacy/` — unreferenced experiments kept for reference; never built.

Unity build rules: add new `.c` files to `core/init.c` at the right point
(order matters), and write includes relative to `kernel/` (Kbuild passes
`-I$(KSU_KERNEL_DIR)`).

## differences

### C-style
- GNU23, but written in a way compatible to GNU17/GNU11 compilers.
- pointer-heavy. assumes little endian on everything.
- metaprogramming is actually happening: compile-time overloading/reflection/contracts, RAII-like cleanup, template-like type trickery
- compat and backports are also done through that metaprogramming (mostly redefinitions)
- heavy use of compiler attributes / builtins, this is intended.
- minimum is GCC 4.9 / Clang 9

### build system
- unity build, single unit
- causes heavy inlining (high stack overflow risk)
- ensure inlining control (inline, noinline attributes)
- stack safety is disabled
- redefines str/mem fn's to builtins

### hooking
- wired up for aarch64 and armeabi, k3.0 ~ mainline (7.2 as of current)
- prefer syscalls and LSM always
- the syscall backend is internal: ARM64 + kallsyms uses callsite inline
  hooking for execve/faccessat/newfstatat, everything else uses the table.
- the table is still compiled into the ARM64 backend as the fallback for
  symbols that cannot be patched (and for reboot/newfstat).
- branch-link probes the real table with a same-value slot write first and
  only mirrors it when both the direct and vmap write paths reject the table.
  Without the fallback there is no entry `adrp` patch and no live mirror;
  with it, the mirror stays because reboot still has no callsite replacement.
- keep table edits minimal: restore every entry that branch-link can replace
  instead of leaving a wrapper behind; reboot remains the one permanent table
  entry because it has no branch-link target.
- LSM handlers live once in `hook/lsm/common.h`; the version-specific backends
  (`ultralegacy`, `list`, `static`) only swap the dispatch slot or callsite.
- `security_file_permission` is the single read/write choke point: it carries
  the init.rc read hook and mount_hide, so `sys_read` is not hooked anymore.
- the user-facing switches are `KSU_AUTO_HOOK` (syscall) and
  `KSU_LSM_SECURITY_HOOKS` (LSM). `KSU_AUTO_HOOK` defaults to y, or n when
  SUSFS is enabled so SUSFS inline hooks win; setting either to n leaves
  that layer to manual inline hooks in the kernel source.
- an explicit `KSU_AUTO_HOOK=y` wins over SUSFS for the KSU syscall backend.
- `KSU_AUTO_HOOK` selects the syscall backend internally: ARM64 + kallsyms
  (3.10+) gets branch-link, everything else gets the table.
- manual hooking is still supported and will be kept forever.

### sucompat
- tweaked for downstream
- simd-like, last word first, per word compare
- sucompat gate is tweaked too

### LSM framework
- one handler set in `hook/lsm/common.h`; only the install mechanism changes
- 3.x replaces the `selinux_ops` function pointers; no kallsyms required.
- 4.2 ~ 6.8 hijacks the first `security_hook_heads` list node.
- 6.8+ patches the `security_*` call site; ARM64 + kallsyms only.
- `KSU_LSM_SECURITY_HOOKS`: y installs one of the backends above; n
  compiles `manual.c` and expects the exported `ksu_*` calls in
  `security/security.c`. There is no separate manual symbol.
#### task_fix_setuid LSM
- upstream was on this before
- for seccomp disabling and umount feature
- we don't have seccomp filter caching
- we just disable seccomp on setuid LSM
- we also reuse this seccomp status as sucompat gate
- we do this regardless of kernel version
#### pkg_observer is on inode_rename LSM
- upstream was on this before
- this is faster, we filter uid
- we dont watch a full folder for shit
- throne_tracker's first run is synchronous by default due to FDE/FBEv1
- kthreaded on successive runs
#### security_file_permission LSM
- the single read/write choke point; carries both init.rc read and mount_hide
- after all we just need file pointer
- sys_read no longer has a hook of its own
- we also use this for "second stage apply" instead of execve_ksud

### selinux_hide
- we have a thin implementation downstream
- no kallsyms reliance, we hunt file operations instead, we try to keep this if possible.
- selinuxfs transaction writes consume `simple_transaction_get()` before any
  hidden-context rejection, so a rejected write still makes the fd `-EBUSY`.
- transaction checks use the same field boundaries as `sel_write_context()` /
  `sel_write_access()`; ignored tails, bytes past the first NUL, and
  `scontext=`/`tcontext=` tags are not scanned.

### safe mode
- the implementation accepts 3x VOLUME_UP or 3x VOLUME_DOWN to trigger safemode
- we have a dedicated input handler for this
- this will be disabled once ksud runs on_post_fs_data / ksu_is_safe_mode
- if theres no ksud to call it, it will disable itself 30s after init.rc load
- this should be enough allowance time from init.rc to post-fs-data

### kthreads
- theres a lot of these on the codebase even for mundane tasks
- turning off hooks, watchdogs, garbage collection basically

## 'We need to see the compiler as an enemy' section.
- constexpr is broken on clang <19 even on -std=gnu23. IR generation fails.
- gcc 4.9 has issues on casted designated init. [related](https://github.com/torvalds/linux/commit/e8c07082a810fbb9db303a2b66b66b8d7e588b53)
- some have autistic inlining which will oom compilation for \__attribute\_\_((flatten)) (e.g. sultan). avoid.
- some kernel+compiler combo reads \__attribute\_\_((cold, noinline)) as __init, which evicts our fn. avoid.
- static_assert on fn ptr (e.g. static_assert(!!&fn);) on clang <14? fails. compiler thinks it has to prove constness, it works like assert(!!\__builtin_constant_p(fn)) NOT assert(__builtin_constant_p(!!fn))
- static initialization on fn ptr w/ _Generic fails compilation on custom clang 17~20 (e.g. neutron 17), workaround is to declare as nullptr and then init before use. codegen is same.


