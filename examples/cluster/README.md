# Cluster Example

Demonstrates `github.com/oarkflow/vayu/cluster`:
- Zero-alloc FNV-1a rendezvous hashing (`PreferredOwner`)
- Fenced `LeaseStore` + fail-closed `ManagedLease`
- `OwnerTable` + `Router.Resolve`
- Raw HTTP/1.1 `Forwarder` (no `net/http`)
- `MemoryOutbox`, `MemoryInbox`, and `PartitionConsumer`

## Run

```bash
go run ./examples/cluster
```

## Test & Benchmark

```bash
go test -v -race -bench=. -benchmem ./cluster/...
```
