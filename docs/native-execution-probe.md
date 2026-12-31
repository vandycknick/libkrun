# Native execution-state diagnostic

`native-execution-probe` is an explicitly invoked, developer-only Linux x86_64
standalone target. Its feature is a diagnostic build exclusion, not a qualification
input. It never grants a live bit, creates a machine pause token, exposes a capture
C API, or bypasses a missing production provider. Diagnostic builds remain excluded
from native availability. Commit 6 enables the implemented native pause primitive
in supported normal builds. Native capture, restore, fork and incremental support
is declared for the KVM x86_64 lane only (see “Native operation declarations”
below); public operations remain `not-delivered`, and unrun lanes remain pending
qualification.

The probe uses the production `Vmm`, `CpuController`, typed owner commands,
execution envelope codec, `ValidatedExecution`, and `build_restore_prepared`.
The fixture constructor has an **actually empty** legacy/virtio attachment inventory.
Its constant input bus callbacks complete real KVM IO/MMIO exits; they are not
successful substitute state providers. A fixture RAM copy is bounded to exactly
3 MiB, is never advertised as the production RAM image API, and does not qualify
private mapping, sharing, incremental capture, dirty coverage, reclaim or activation.
The restore constructor executes no cold-boot payload/FDT/register initialization.
The initial closed xstate witness is x87/SSE/YMM. Additional actual exposed xstate
components are a named unqualified profile, never hidden by CPUID suppression or
reported as exercised by a RAM sentinel. If the ordinary production profile
requires another component, its live workload/proof remains a local acceptance
blocker, not permission to substitute the fixture or declare that Linux gate done.

Fixture RAM is raw only during bounded cold loading. Once constructed, every
runtime fixture read/write uses the production `RuntimeGuestMemory` domain.
The existing execution coordinator closes and drains ordinary writers before
native save, retains native-effects authority through terminal CPU ACKs, then
seals, harvests and rearms the cut. Resume reopens that domain before preparation
and fixture seed writes, which belong to the next epoch. CPU resources and
accepted commands retain the domain and VM backing even when cleanup fails.
The probe reports a cleanup deadline as failure, never as successful reap.
These ownership rules do not turn `memory.fixture` into a baseline or production
RAM image, and grant no additional qualification.

### Device state headers

Each encoded device payload starts with an eight-byte magic and a little-endian
`u16` schema, checked before the existing codec version and device binding fields.
Schema 1 uses `KRUNBALL` (balloon), `KRUNBLKS` (block), `KRUNNETS` (network),
`KRUNRNGS` (entropy), `KRUNVSKS` (vsock), `KRUNCONS` (console), `KRUNGENS`
(generation), and `KRUNLEGS` (each legacy device record). Magic and schema
mismatches retain typed expected/found errors through the provider boundary;
truncated headers fail decoding. Queue and MMIO transport snapshots are
sub-records of the independently versioned device envelope, not standalone codecs.
The RNG payload is now 32 bytes; generation payloads retain their existing
conditional receipt fields after the new ten-byte header. Older unheaded payloads
are intentionally rejected, not migrated.


### Candidate-only integrated hardware IRQ witness

Linux x86_64 builds with `native-device-probe`, `blk` and `net` expose the
Rust-only `api::live::irq_probe` module and `VmmHandle::irq_probe`. This is a
diagnostic build surface, not a production availability or qualification grant.
Normal builds contain neither its mailbox requests nor its owner state.

`Fixture::new` bounds binary input to 0x3000 bytes and symbol input to 65536
bytes, validates the original witness symbols, and supplies explicit source
construction inputs. `ProbeRequest::Initialize` requires the current paused
source token, four original CPUs with AP2 still uninitialized, and the actual
kernel command line `maxcpus=2 memmap=16M$448M memmap=64K$448K`. It uses the
existing witness parser, RAM bootstrap and native AP2 owner command, with the
actual RNG attachment (`rng-line-padding-0` or `virtio_rng`), not a duplicate
fixture device. Its caller deadline is capped at five seconds; accepted native
effects remain owned through reconciliation. The pause token remains valid for
the ordinary clock-only generation and resume sequence. Initialization failure
leaves the owner failed/fenced and retains accepted native effects for cleanup.

`ProbeRequest::Observe` returns the original 23 RAM words, both IRQ publication
epoch reads, and optional native vector-224 IRR/ISR/deadline values from the
retained AP2 cut. These native values describe that cut, not a fabricated live
sample. `ProbeRequest::Command` accepts only `Pending`, `Reset`, `Accept` and
`Unmask`, which write the existing guest command numbers 2, 12, 11 and 10.
Commands require a running owner and the original single-initialization RAM
identity. A restored child can observe and issue those guest commands, but can
never initialize, register source observers, replace the IDT, or reseed native
state through this API. Generation, activation and thaw remain the normal owner
barriers.

The diagnostic host query reuses the real machine-less KVM observations and
prerequisite reducers. Capture and restore compatibility use the native
`silo.live-state/1` schema and guest architecture, never source/build identity.
Neither diagnostic query access nor schema compatibility grants live operations
or qualifies the IRQ experiment.

## Required evidence, not a reduced production gate

The assembly fixture proves only the CPU execution sub-barrier. It does not boot
Linux and deliberately leaves PIT unprogrammed. It cannot prove that the ordinary
production Linux kernel has retired PIT. The observed production kernel 7.2.2,
two online CPUs, `tsc`, per-CPU `lapic-deadline`, empty broadcast selection and
local timer interrupt progress were recorded separately in
`/home/nickvd/sm/silo-smoke-14o1a_79/evidence/phase09-guest-clock-inventory.log`.
Those observations do **not** establish the native PIT predicate, frozen PIT phase,
execution restore, or device-provider completeness.

The ordinary kernel's exact retired-PIT predicate and the complete production
execution/busy-device gates remain required. Do not replace them with this fixture
or a forced guest clocksource. `native_execution_linux.c` supplies a per-online-CPU,
affinity-pinned, live GPR/x87/SSE/YMM userspace workload for the ordinary Linux gate.
Its sentinels are seeded only once; the worker loops make no calls that could
spill/reload the sentinels. The reporting thread records real monotonic/boot-time
samples and sustained per-CPU progress. It does not alter kernel timer selection.
AVX eligibility is read from the actual guest's CPUID XSAVE/OSXSAVE/AVX bits and
XGETBV(0)'s x87/SSE/YMM enablement. Detection has no compiler CPU-model runtime
dependency; the existing live YMM sentinel workload is unchanged.

`native_execution_controller.py --production-driver <executable>` invokes an
actual production integration driver with the exact kernel and workload paths.
The driver must use commit 6's actual devices/providers, host-owned destination
bindings and normal boot path, not the CPU-only constructor. The controller
requires named observed witness records for normal kernel/native PIT admission,
original due/no-IRR and pending timers, pending-plus-future, masked/unmask,
in-service/EOI, offline/HLT, live xstate, IO/MMIO completion, long prepared dwell,
contemporary clocks, three fresh generations, source resume, partial install,
missing-provider refusal, busy block/net/vsock/console, balloon/RNG/legacy and
shared native IRQ behavior. An absent driver records these gates **pending**,
never passing. A supplied driver's failure fails the invocation. The extension is
not an authority to grant capabilities, and a JSON assertion alone does not replace
review of its raw native/guest observations.

Actual KVM arm64 and HVF arm64 runtime gates remain pending owner lanes. Linux
compilation and target-neutral codec tests do not prove those platforms.

### KVM-TSC-DEADLINE-EARLY: non-blocking host limitation

Only the absolute no-early TSC-deadline delivery requirement is non-blocking.
The whole-machine check still samples every future/halted, pending-plus-future
and masked-future continuation on both source and destination. It retains the
unchanged original comparator `D`, actual ISR TSC, wrap-safe signed
`ISR_TSC - D` in ticks, TSC rate in kHz, host release/version, case and
source/child linkage, plus the original and coherent delivery snapshots.
Negative deltas are explicitly `known-host-limitation`; nonnegative deltas are
`not-observed`, not proof that the host can never deliver early.
The closed `absolute_timer_delivery` witness has status `observed-not-gating`,
never `passed`, and uses the same bounded, digest-bound artifact collection as
the other witnesses. Overall `passed` means the remaining blocking assertions
completed, not that the absolute timing requirement passed.

The tracked evidence is `target/phase09-evidence/timer-traced-01`: 16/16 early
source-only deliveries without intervening reconstruction, with full exact
MSR/IRQ trace. The [upstream discussion](https://lkml.rescloud.iu.edu/2312.2/06707.html)
is contextual evidence, **not** a filed matching bug or a fixed-version
announcement. No corruption or application failure was observed; that is not
a claim of no possible application impact. Do not use a custom host kernel,
host timer tuning, a guessed fixed-version cutoff, comparator rewriting or
synthetic IRQs to hide the observation.

Revisit **KVM-TSC-DEADLINE-EARLY on 2026-12-01 and on host kernel updates**:
retain host revisions and repeat the same source-only and restored exact
MSR/IRQ observations, compare signed deltas and check upstream evidence before
changing the exception. Restore strict gating only with an explicit reviewed
policy change supported by that evidence.

All other gates remain blocking: coherent publication, exact original
comparators, exact interrupt/EOI counts, native cause restoration, clock/offset
relationships and positive residual/preparation bounds, isolation, continuation,
and cleanup/reap. The CPU-only diagnostic has no absolute ISR-versus-comparator
oracle; its wrapper reports this requirement `not-measured` and retains the
existing coarse residual/dwell and all other checks. The ordinary provider-cycle
wrapper also reports `not-measured`. Neither result establishes this timing
requirement. Phase 9 remains incomplete until its remaining gates actually run.

Main can run the host-independent policy regression tests with:

```sh
python3 -m unittest discover -s src/libkrun/examples -p 'test_native_device_execution.py'
```

Then run the closed whole-machine invocation below with fresh evidence and the
existing exact production inputs; the implementation agent does not run gates.


## KVM memory tracking and native effects

The Linux backend retains each successful RAM registration, including its full
address-space/slot ID, original flags and backing lifetime. Construction binds
these records to the common memory domain. Source arming allocates every slot
bitmap before enabling ordinary `KVM_MEM_LOG_DIRTY_PAGES` on the exact retained
registrations, preserving other flags. The explicit tracked restore initializer
preallocates all records and buffers, registers every slot with logging enabled
from its first registration, and returns the initial epoch before execution
installation, not merely before the first `KVM_RUN`.

Exported VM descriptor owners retain the registered backing and bound domain,
including while an asynchronous IRQ-route worker outlives a failed VMM owner.
vCPU constructors retain that same owner before their native descriptors can
escape. The final VM descriptor closes before the retained backing is released;
ordinary Stop completion is not the lifetime guarantee.

Native execution commands require the domain's native-effects authority through
their terminal acknowledgment. In particular, `SET_MSRS` can write guest RAM via
the KVM PV wall-clock MSRs. A failed or short native operation is not proof that
RAM was unchanged; coverage is invalidated without discarding known dirty bits.
CPU command journals retain the terminal result, not the completed authority.

Final CPU harvest follows all native save operations and ordinary writer drain.
It uses fixed, exact-size slot buffers, immediately retaining each result in the
common dense page map, including non-word-aligned region starts and masked
padding. An entered failing `GET_DIRTY_LOG` loses coverage even when a later
retry might return no bits. The backend does not retry it, clear retained
dirties, or accept a baseline. Successful ordinary GET already reprotects the
slot; rearm only consumes its exact cut/epoch witness without another ioctl.
Tracked registrations cannot be replaced or exported as an untracked mapping.

Resume recovery after an uncertain harvest requires the exact retained memory
cut and a reconciled or captured CPU execution cut. It re-establishes actual CPU
tracking, but retains the dirty union and invalid coverage. The next capture
therefore materializes a full `coverage-lost` image; only acceptance of that full
candidate restores reusable baseline coverage. A stale or foreign cut cannot
authorize this recovery.

The production Rust control handle exposes
`recover_memory_cut(pausing: OperationId, operation: OperationId, deadline: Instant)`
and returns `Result<PauseToken, LiveError>`. `pausing` must name the original
failed pause; `operation` is a separately allocated fresh operation ID. Its typed
live request authenticates that exact failed pause in the retained `Cut` phase
before using the existing memory recovery guard. Reconciled, captured CPUs,
the exact retained execution and memory cuts, uncertain or post-effect dirty
failure, and no capture attempt are required. Wrong, consumed or repeated
authority cannot recover another pause. Recovery failure leaves the cut fenced.

Successful recovery returns the original pause's token and continues ordinary
capture without replaying the failed harvest. It does not clear the retained
dirty union or restore coverage: incremental requests must select full
`coverage-lost` until that full baseline is accepted. The diagnostic recovery
entrypoint still uses the same guarded native implementation. Neither entrypoint
grants production qualification, and the production live vector remains
unqualified.

`api::live::inspection::decode_device_transports` reads the existing bounded
device envelope without constructing a VM. Its validated transport projection
preserves queue addresses, negotiated features and ring counters, so an external
observer can compare a saved reporting completion with the exact sealed RAM.
This observation does not grant restore or execution authority.

These are implementation invariants, not native qualification evidence. Pure
slot/bitmap regressions require no KVM. Main must separately exercise every
actual slot, repeated writes across accepted generations, partial-harvest
retention, and restore-time wall-clock writes before any guest entry.

## KVM arm64 source counter contract

Cold source construction establishes `KVM_ARM_SET_COUNTER_OFFSET` before creating
any vCPU, so physical and virtual guest counters share one epoch from the first
instruction. Fresh restore establishes the same policy before `VCPU_INIT`.
The saved VM record names this common-counter model explicitly; unknown model
tags are rejected rather than interpreted as the old, distinct native defaults.
KVM ignores subsequent counter writes through `SET_ONE_REG` after this policy is
set, so restoration never relies on those writes to repair an epoch mismatch.

Before fencing either timer, each source owner retains physical/virtual/physical
counter observations and verifies that the virtual sample lies within the
wrap-safe physical sampling interval. Sequential samples need not be equal.
The common cut uses the retained virtual sample of the first saved CPU. Final
preparation displaces both counter views together and replays the original
physical and virtual comparator/control values unchanged, preserving future and
already-due timer relations rather than translating one timer into another epoch.

The ARM owner gate must observe **both** counter views and **both** timer families
before capture, after same-source resume, and after fresh restore, including
prepared dwell longer than a future timer's residual. Counter displacement and
original due/future residuals must survive; virtual progress alone is insufficient.
That native gate remains **pending**. The x86-only standalone commands below
cannot exercise or qualify it.

Primary semantics: [KVM API section 4.138](https://docs.kernel.org/virt/kvm/api.html#kvm-arm-set-counter-offset)
and [Linux timer initialization and common-offset installation](https://github.com/torvalds/linux/blob/v6.18/arch/arm64/kvm/arch_timer.c).

## Main-only commands

Nothing listed here has been executed as part of the source handoff. Run from the
production checkout, after the integration owner has landed all slices. No Cargo
test may create a VM. Stop any individual command after five minutes; retained
runner timeout evidence is a failure, not a successful native reap.

Build the opt-in standalone target through the normal native build environment:

```sh
make native-execution-probe
```

Build the fixture outside Cargo tests, retaining the ELF and exact symbols:

```sh
mkdir -m 700 -p target/native-execution-inputs
cc -c -nostdlib -fno-pie -m64 -o target/native-execution-inputs/fixture.o src/libkrun/examples/native_execution_fixture.S
ld -nostdlib -Ttext=0x1000 -e _start -o target/native-execution-inputs/fixture.elf target/native-execution-inputs/fixture.o
objcopy -O binary --only-section=.text target/native-execution-inputs/fixture.elf target/native-execution-inputs/fixture.bin
nm -n target/native-execution-inputs/fixture.elf > target/native-execution-inputs/fixture.symbols
cc -O2 -pthread -static -o target/native-execution-inputs/native-execution-linux src/libkrun/examples/native_execution_linux.c
```

If the host C toolchain lacks static libc/pthread archives, an installed Zig
toolchain can provide the static musl build without a compiler CPU-model runtime:

```sh
zig cc -target x86_64-linux-musl -O2 -pthread -static -o target/native-execution-inputs/native-execution-linux src/libkrun/examples/native_execution_linux.c
```

Use the actual ordinary staged kernel file for `KERNEL`, not a replacement fixture
kernel. It is fingerprinted as provenance by CPU-only runs, not booted by them.
Each command below is a separate bounded gate invocation. Select both CPU counts
for every positive case except `offline`, which requires two CPUs:

```sh
python3 src/libkrun/examples/native_execution_controller.py \
  --probe "$PWD/target/debug/examples/native-execution-probe" \
  --fixture "$PWD/target/native-execution-inputs/fixture.bin" \
  --symbols "$PWD/target/native-execution-inputs/fixture.symbols" \
  --kernel "$KERNEL" --evidence "$EVIDENCE/cpu1-future" --cpus 1 --case future --dwell-ms 2000
```

Repeat with `--cpus 1` and `--cpus 2` and each `--case`:
`future`, `due`, `due-no-irr`, `masked`, `pending-future`, `in-service`, `io`,
`mmio`; then `--cpus 2 --case offline`. Use a fresh evidence directory for each
invocation. `due` requires an actual materialized original IRR cause with a zero
comparator. `due-no-irr` holds a real input callback while the original comparator
expires and requires the actual due nonzero comparator without IRR/ISR. If native
completion semantics produce another cut, that case fails rather than substituting
a timer or filtering the witness away. No fixture host wake/rearm is used to make
continuation pass. Masked delivery changes guest interrupt acceptance only.

Run `--case active-pit` and `--case count-lapic` separately for both CPU counts.
These genuinely program the unsupported native timers and require named refusal;
they are not skipped positive production-profile tests. Existing Phase 8's
active-PIT control-responsiveness probe remains separate and unchanged.

Every positive invocation runs source resume, an actual incomplete install
completion barrier, and three fresh-process restore/progress/recapture generations.
The incomplete-construction case holds the last owner's **real successful native
Installed ACK** past a 200 ms absolute deadline. The constructor must fail while
retaining the actual attempt, with no accepted Release and this CPU-only
fixture's unchanged RAM observation, then stop/reap through the same journal.
This is an actual native-completion timeout,
not a fabricated setter error or proof of a short native MSR transfer. Known
malformed state must still reject before construction; no validation hole is
introduced to make the failure gate possible. The original source is
stopped/reaped before the first destination process is launched. Each prepared
dwell exceeds the original 500 ms future sleep; final common preparation must
preserve its residual guest time. A retired ancestor CPU payload cannot pass the
child recapture comparison. The offline AP is actually started by guest INIT/SIPI
after the first restore, so subsequent generations correctly capture live CPUs.

Only after the original timer/IO cause has passed its exact-once oracle, the guest
starts new sustained work: 10 ms deadline sleeps plus actual IO and MMIO inputs.
Every online CPU must finish at least ten of each during the observation window.
This later workload cannot repair a lost original cause: it begins after that
assertion. Its sentinels remain live and are never reseeded. Recapture first asks
the guest to stop that new workload, then captures a separately programmed
original future/pending/masked/in-service cause for the next generation.

Invoke the production extension once its actual driver is available, adding:

```sh
  --production-driver "$PRODUCTION_DRIVER" \
  --linux-fixture "$PWD/target/native-execution-inputs/native-execution-linux"
```

Each CPU-only subprocess has an explicit 120 s aggregate watchdog. The complete
production driver has a separate 600 s aggregate watchdog, matching Main's
standalone driver watchdog: the retained direct scenario alone takes 207–235 s
before all pressure cases. These are harness scheduling bounds, not native
operation or timing oracles. Native requests remain bounded at 5 s and pressure
reads at 30 s; their original deadlines are unchanged.

On timeout, the Linux diagnostic controller first sends SIGINT only to its owned
driver, allowing Python `finally` blocks to close native/netd resources. It gives
that unwind at most 120 s of cleanup-only grace, allowing multiple nested existing
per-session waits (10 s native reap, 15 s netd terminate, 5 s netd forced reap),
without changing any of those waits or the 10 s native stop deadline. It then
SIGKILLs remaining members of the owned group and bounds the controller's final
reap at 10 s. This grace is additional cleanup time after the aggregate watchdog,
not extra time to complete an operation successfully.

Ownership comes from `Popen(start_new_session=True)`: the actual driver PID is
the new session and process-group leader, and current native/netd spawn paths
inherit that group without detaching. Only that group is force-signalled, never
the invoking shell's group or PIDs found by scanning. `waitid(WNOWAIT)` observes
the leader's graceful exit without reaping it, reserving its PID/PGID until after
the final group signal, including when descendants outlive the controller.
Descendants that deliberately detach are outside this current driver contract.
Invocation evidence separately records observed graceful leader exit, group-kill
delivery, final leader reap/status and any cleanup errors. None establishes a
native cleanup ACK or descendant reap: timeout remains failure with
`native_cleanup_acknowledged: false`, even if the interrupted controller exits 0.
The real-subprocess regressions exercise both a controller's `finally` cleanup
and a surviving descendant's actual socket lifetime, without native devices:

```sh
python3 -m unittest discover -s src/libkrun/examples -p 'test_native_execution_controller.py'
```

`PRODUCTION_DRIVER` receives `--evidence <dir> --kernel <path>
--register-fixture <path> --execution-completeness --busy-devices`.
The required result is schema 1, `scope: whole-machine-production`,
`status: passed`, `all_reaped: true`, `qualification_eligible: false`,
`native_pause: false`, with exactly the named `witnesses` keys in the controller's
`production_extension` function. Every witness has exactly `status: passed` and
`observations: [{path, bytes, sha256}, ...]`. Paths are relative regular files
inside the driver's evidence directory; the controller independently checks
lengths and digests. Each witness has 1–64 observations, each at most 16 MiB,
with at most 64 MiB of unique observed bytes overall. These are retained native
and guest facts, not a boolean substitute for them. Commit 6 admission is a
separate reviewed decision, not a driver flag or generated JSON value.

## Pure test filters

These audited filters call only argument/closed-case validation, JSON escaping,
bounded `GuestMemoryMmap` copying and actual private regular-file/FIFO checks.
None calls `run`, opens KVM, constructs a VM, starts a CPU thread or requires a
kernel/init image:

```sh
cargo test --locked -p libkrun --features native-execution-probe --lib native_execution_probe_closed_cases_and_bounds
cargo test --locked -p libkrun --features native-execution-probe --lib native_execution_probe_json_escapes_native_errors
cargo test --locked -p libkrun --features native-execution-probe --lib native_execution_probe_fixture_ram_copy_preserves_boundaries
cargo test --locked -p libkrun --features native-execution-probe --lib native_execution_probe_fixture_files_are_bounded_private_and_regular
```

Main separately runs the common/backend owners' audited pure filters, formatting
and strict native Clippy. Never run wholesale libkrun tests as a hypervisor-free
gate: unrelated existing tests construct VMs.

## Evidence schema and ownership

All generated evidence is private (directories 0700, files 0600), exclusively
created, and retained on failure. The controller records each exact command,
exit status, duration, stdout/stderr, executable/fixture/symbol/kernel SHA-256,
host kernel and relevant actual KVM acceleration parameters. PID observations
must identify distinct source/destination processes.

Each captured generation contains:

- `execution.state`: actual production bounded canonical codec bytes, including
  live-state schema and architecture, ABI/profile/cut/topology/RAM identities,
  effective CPUID, complete raw/classified MSR inventory and values, MCG_CAP,
  full dynamic XSAVE extent/component layout, GPR/special/debug/events/MP state,
  original deadlines, LAPIC, PIT, PIC/IOAPIC and common source clock tuple.
- `native-inventory.txt`: a complete typed debug rendering of that same actual
  state, not a second codec or substituted inventory.
- `memory.fixture`: exactly the stopped fixture's bounded RAM, after native
  controller/CPU capture. This is not a production RAM-image format.
- `capture.json`: scope, case, CPU count, strict malformed/profile/schema/
  missing-participant refusals, repeated capture equality and a real exclusive
  output failure followed by equality-preserving recapture.
  MSR batch counts are explicitly labelled **derived from successfully checked
  native transfers, not a raw return ledger**: the production getter checks the
  actual requested/completed equality before returning each bounded vector.
  State/model vectors are chunked at 256; MCG_CAP, TSC and deadline GETs each
  check one entry. Native short-transfer failures retain their real requested/
  completed/first-missing-index error. No short-transfer failure is invented.
- Source `withheld-capture-ack.txt`: the actual typed owner ACK held past the
  common deadline, including native failure details when capture fails. Success
  requires matching CPU/request/key and retained payload; the same journal
  reconciles it before release. No fabricated successful ACK.
- Source `vm-capabilities.json`: actual VM XSAVE2 extent and deadline support.
- Controller generation manifests record every object size and SHA-256; an actual
  failed partial destination install must leave the source manifest unchanged.

Each successful process record additionally carries actual preparation key/plans
and the same source/destination paired clocks used by native time preparation,
final preparation latency, original future residual, real original IRQ/arm counts,
sustained progress, contemporaneous BSP/AP/BSP TSC bracket (normalized by the
saved offset difference, never independently stale RAM fields), and completed
stop/reap. A failed fresh install retains its actual VM/owner handles until stop
and reap; the accepted-Release ledger must remain false before any first entry.
Partial install never falls back to boot. This CPU-only fixture also checks
unchanged fixture RAM through dwell; that observation is not a generalized
production no-entry criterion. Failure records preserve cleanup outcome;
process timeout explicitly does not claim native cleanup acknowledgement.

The shared target-neutral KVM/HVF schema remains production code, not probe-owned
state. KVM time admission uses the exact unscaled common TSC relation, with no
ordinary `IA32_TSC` replay; the original future/due/masked/pending comparator is
reinstalled after the absolute offset and LAPIC. Reset/qualified retired PIT state
is fully inventoried and natively fenced; active/unclassified PIT and unqualified
count modes refuse by name. The production Linux retired-PIT predicate remains
unproven until the normal-kernel gate actually establishes it.

Linux x86_64 diagnostic execution has passed all 21 prescribed cases: eight
positive cases and two timer-refusal cases at each CPU count, plus the two-CPU
offline case. Evidence is retained under `target/phase09-evidence/`: CPU1
`future-03`, CPU2 `future-02`, and attempt `01` for the other cases.
Earlier failed attempts remain retained. These results do not qualify the
ordinary Linux guest profile, device providers, or any public live operation.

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
