# B3943 — pathwalk shared dependency cost

Issue: KI-1692

Goal: remove repeated mount-idmap lock/refcount work from every same-mount pathname component.

- [x] Traced both ordinary and LOOKUP_PARENT permission rungs to one
  `VfsPath::idmap()` spinlock and Arc clone per component.
- [x] Rejected persistent `VfsPath` caching because an anonymous open-tree
  mount's idmap can be replaced while paths still retain it.
- [x] Tested an operation-owned `Nameidata` snapshot instead. The idmapped
  crossing positive control and all focused namei tests passed.
- [x] Rejected after two benchmark boots. Across ten samples versus B3940,
  `newfstatat_path` regressed 3.02%, `openat_close` regressed 1.87%, and the
  fd-only control regressed 0.99%. No kernel code is retained. Artifact:
  `/home/nd/ai/perf/B3943-pathwalk-idmap`.
