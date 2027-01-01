# Local go-diskfs patch

Production Go sources and LICENSE copied from go-diskfs v1.9.4. Tests,
fixtures and examples are omitted. The upstream module path is preserved
through the parent module's local replace directive.

`filesystem/fat12/fat12.go`, `writeDirectoryEntries`: pad serialized directory
entries to the existing cluster chain length. Directories created outside
go-diskfs can have more allocated clusters than their live entries require.
Without padding, writing a FAT32 root with two 4096-byte clusters and entries
that serialize to 4096 bytes panics on the second cluster with
`slice bounds out of range [:8192] with capacity 4096`. This terminates the
Card Updater before its first settings data write. Preserve the chain and
write zeros to its unused tail; do not free or relocate directory clusters.

Reproduced against the actual GADNET 0.1.51 boot image. Regression coverage
lives in the parent module's `internal/card` tests.
