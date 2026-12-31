## Production Rust capture and restore API

The Rust-only `libkrun::live` and `libkrun::live::restore` interfaces expose
owned capture outputs, retained capture/baseline identities, descriptor-fed
restore inputs, prepared restore tokens and explicit activation fences.
The standalone diagnostic API above is not a substitute for exercising
these production interfaces.

Production execution compatibility requires matching native live-state schema
and guest architecture. Source revision, compiler identity and checkout
cleanliness are not compatibility criteria. State-object authentication and
capture/profile/topology/RAM consistency checks still apply.

Cold-boot kernel console replacement accepts `console=` as the last command-line
argument, without requiring a trailing space or another boot option. The
restored-Silo fixture uses this form before its first capture.

Accepted operations belong to the VM, not to the caller waiting for a reply.
A caller deadline is not cancellation. Reconcile capture status using the
exact retained capture identity before accepting, abandoning or releasing
the result. Unresolved captures block resume. Successful output receipts
require closed native writers; accepting a baseline additionally requires
the exact authenticated read-only files. Releasing a result does not discard
the independently retained accepted baseline.

Restore consumes owned RAM, layout, execution and device descriptors plus
an exact destination resource inventory. Construction keeps CPUs parked and
network/non-agent endpoints fenced. The generation acknowledgement and
explicit endpoint release are separate operations. Construction and prepared
callback failures may return a `FailedRestore` owner; retain and reconcile
it through actual terminal cleanup rather than replacing its accepted stop
identity when a caller deadline expires.

The Silo checkout provides `virt/vmm/examples/native_live_api.rs` and
`smoke/silo_smoke/native_live_api.py` for the real engine/public-API proof.
See its `smoke/README.md`, “Public native capture/restore API proof”, for
exact build commands, input roles, bounded cohorts and diagnostic-kernel
separation. Cargo tests remain hypervisor-free. A passing compile, codec
test or cold generation cohort does not establish fresh-process restore,
incremental capture, sharing or endpoint-release correctness.

Evidence from the actual exported path gates native support declarations.
It does not deliver Silo's public monitor lifecycle commands or establish
HVF/KVM arm64 qualification from a Linux x86_64 run.

### Native operation declarations

`NativeLiveOperations::for_lane` is a build-lane table. It does not observe the
host, construct a VM or grant runtime qualification:

| Lane | pause | capture / restore / fork / incremental |
| --- | --- | --- |
| KVM x86_64 | supported | supported |
| KVM arm64 GICv3 | supported | unsupported, `NotImplemented` (pending) |
| HVF arm64 GICv3 | supported | supported |
| excluded build | unsupported, `BuildExcluded` | unsupported, `BuildExcluded` |

The KVM x86_64 declaration rests on the passed exported-API cohorts `api`,
`incremental`, `partial`, `restore-failures`, `failures`, `late`, `absent`,
`expiry`, `restore-timeout` and `faults`, each with every owner reaped. The
HVF arm64 declaration rests on exported-API runs on Apple silicon (macOS 26):
full and incremental capture, source resume, fresh-process restore and two
children from one capture, at 1, 2 and 4 vCPUs, each with every owner reaped.
The KVM arm64 lane changes only after its own exported-path gates pass. A supported native
operation is a primitive, not public delivery: Silo still reports every public
live operation `not-delivered`, and a lane declaration does not admit every
storage or device profile (raw and read-only flat VMDK block admission still
applies).

### Descriptor-only compatibility admission

`krun::live::inspection::inspect_compatibility` borrows read-only, close-on-exec
execution, device and layout files plus their exact authenticated identities.
It checks bounded native codecs, the exact native producer, execution lane and
retired-Linux-PIT profile, cut bindings, RAM geometry, supported provider payloads,
queue geometry and semantic destination attachment expectations. The immutable
result exposes the authenticated CPU topology, RAM layout, device routing,
transport state and provider pins. Callers do not parse or echo opaque native
device payloads. The destination MAC is not an exact source pin.

On the admitted KVM x86_64 lane, admission observes actual destination CPUID,
MSR inventory and model values, MCE capability, XSAVE extent/component layout,
unscaled TSC rate and host clock semantics. These use the same CPU destination
checks as construction. The documented KVM system APIs cannot return the exact
vCPU TSC rate or all model-MSR values. Admission therefore owns one ephemeral
empty host-profile VM and one vCPU, queried only and never run. It installs no
captured state, registers no RAM, constructs no child identity/directory, opens
no disks or network resources, and closes both descriptors before returning,
including on failure or deadline expiry. Every unavailable observation refuses;
a lane name alone is never compatibility evidence. The unqualified arm64 lanes
refuse with a missing destination-register-inventory diagnostic.

This observer is distinct from child allocation. All child directory, disk,
network and restored-VM construction remains after admission. The manager must
retain immutable-inode leases and verify the complete RAM stream separately.
Admission grants no install authority: native construction authenticates its
inputs and repeats destination checks. Cargo regression tests exercise bounded
malformed metadata, semantic expectation mismatches and queue geometry without
opening `/dev/kvm`, creating a VM or mapping guest RAM.

KVM semantics: [system feature-MSR queries and vCPU TSC queries](https://docs.kernel.org/virt/kvm/api.html).
