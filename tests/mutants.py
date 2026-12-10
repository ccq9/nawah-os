#!/usr/bin/env python3
# Origin: Sol OS (d54f0a5) `tests/mutants.py` (ADR-0002 item 4), adapted here to nawah-os's stages,
# lab driver and evidence rules; re-verified by TST-M0-005 and by every gate's mutation run.
"""TST-M2-MUTANTS (REQ-M2-014), TST-M3-MUTANTS (REQ-M3-010, WP-22) and TST-M4-MUTANTS
(REQ-M4-010, WP-31): seeded-defect mutation testing of the kernel and the system services
against the guest suites — M01..M29 cover arch/, mm/ and sync (M1/M2 suites); M30..M49 cover the
M3 modules (scheduler, objects, syscalls, ELF loader, MMIO window, TLB shootdown, SMP placement,
virtio-blk, FAT32, VFS) and are killed by M3 cases, including the host checks a case runs on the
disk image; M50 onwards cover the M4 modules (process/wait syscalls, tokens, device objects and
polling, system_info, dir_list, and the user-space services svcmgr, authd, configd, netd, sh)
and are killed by M4 cases, console sessions included; M82 onwards cover the M5 modules (displayd,
inputd, sessiond, libui, libnawah-text, and from M92 the kernel's process kill, frame clear and
mouse path and the manager's watchdog; TST-M5-MUTANTS, WP-38) and are killed by M5 cases, the
host suites included (libui's unit tests, the text conformance suites). `--stage` selects one
group; `--shard k/N` runs one shard of it, and NAWAH_GATE_SHARDS=N makes the gate's command merge
the N shard reports into its one verdict (WP-98). A mutant in SECURITY undoes a security fix: the run fails if it survives, whatever the
ratio.

Each mutant is one deliberate defect (a textual patch that must match exactly once). The runner
works in a detached git worktree of HEAD so the real checkout, its build/ directory and the
evidence records are never touched: evidence of the mutant runs goes to a scratch directory
(NAWAH_SCRATCH_EVIDENCE) and tools/project.py attaches nothing in that mode. The worktree holds
every top-level tree of HEAD but evidence/, and a worktree a killed run left is removed at the
next start (WP-130).

For each mutant: apply, build only the artifacts its killer tests need, run those tests
(`project.py boot` for TST-M1-BOOT, `project.py test --only` for every other case). A mutant is
  killed   - at least one killer test FAILs (or times out) ;
  survived - every killer test PASSes; the whole M1+M2 suites are then run before the verdict ;
  invalid  - the mutant does not compile (excluded from the ratio; a defect that cannot build is
             not a defect the suite had to catch).
PASS = kill ratio >= 0.95 over valid mutants. `--check` only applies/reverts the patches and
type-checks them on the host target (what this sandbox can do without the UEFI toolchain).
"""
import argparse, json, os, re, subprocess, sys, tempfile, time, shutil
from pathlib import Path

try:
    import fcntl
except ImportError:  # no flock off POSIX: every lock reads held, so no worktree is ever removed
    fcntl = None

REPO = Path(__file__).resolve().parents[1]
# Where a run makes its temporary directory (`nawah-mutants-*`, holding the worktree `wt`, the
# scratch evidence and the run's lock); only there are the leftovers of a killed run removed.
TMP_ROOT = Path(tempfile.gettempdir())
PREFIX = "nawah-mutants-"
THRESHOLD = 0.95
# Every gate the harness knows (argparse --stage); each must have a HOST_SUITES gate suite that
# mutants.yml runs (TST-M0-005 GateMapping, WP-90).
STAGES = ("M2", "M3", "M4", "M5", "M6")

# WP-98: a gate in N shards. `--shard k/N` runs the selected mutants whose number is k-1 modulo N
# and writes its report, with its identity, to <report stem>.shards/shard-k-of-N.json; with
# NAWAH_GATE_SHARDS=N in its environment the gate's own command runs no mutant and merges the N
# reports into the gate's one verdict, or refuses (MERGE_REFUSED, no verdict line, no report) a set
# that is not exactly the stage's mutants, each decided once, by this very run.
GATE_SHARDS_ENV = "NAWAH_GATE_SHARDS"
SHARD_RULE = "int(id[1:]) mod N == k-1"
MERGE_REFUSED = 3
DECIDED = ("killed", "survived", "invalid")

# The per-case QEMU timeout while a mutant runs. It bounds a mutant that hangs a case, but it
# must not fail a case that is merely slow: the slowest M5 case on the clean tree is
# TST-M5-ELEVATE at ~124 s (CI verify 41232334352, 2026-10-31). The old blanket 90 s failed
# ELEVATE on every mutant in the fairness sweep and counted that infrastructure timeout as a
# kill (run 41232332567). 180 s cleared it then; the slowest committed ELEVATE run takes 156 s
# start to finish (evidence/20261109T104517Z-dece70c2-001, 2026-11-09) and WP-38 adds phase 3i
# (a frozen service, a pointer flood, a second unlock), so 300 s keeps the margin and still
# bounds a real hang.
MUTANT_CASE_TIMEOUT_S = 300


def mutant_build_id(mid: str) -> str:
    """The build identity a mutant's kernel carries. TST-M5-DISPLAY-BOOT decodes the frame's
    build-id bar one hex digit per cell and compares it to BUILD_ID, so the id must be all hex
    (`mutm94` decoded to `000094`, bar_ok=0, and the sweep read that failure as a kill). The
    mutant number in 12 hex digits is unique and decodes cleanly."""
    return f"{int(mid[1:]):012x}"

# (id, file, old, new, killers, note)
MUTANTS = [
    ("M01", "kernel/src/arch/x86_64/gdt.rs",
     "            .write_unaligned(df.0 + df.1);\n    }\n}",
     "            .write_unaligned(df.0);\n    }\n}",
     ["TST-M2-EXC-DF"], "IST1 points at the base of the #DF stack instead of its top"),
    ("M02", "kernel/src/arch/x86_64/idt.rs",
     "        let ist = if vector == DOUBLE_FAULT_VECTOR {\n            DOUBLE_FAULT_IST\n        } else {\n            0\n        };",
     "        let ist = 0 * (vector == DOUBLE_FAULT_VECTOR) as u8;",
     ["TST-M2-IDT-LAYOUT", "TST-M2-EXC-DF"], "#DF gate loses its IST (the const assertion on Gate::interrupt still holds)"),
    ("M03", "kernel/src/arch/x86_64/trap.rs",
     "    add rsp, 16\n    iretq", "    add rsp, 8\n    iretq",
     ["TST-M2-EXC-BP"], "error code left on the stack before iretq"),
    ("M04", "kernel/src/arch/x86_64/trap.rs",
     "    if depth > MAX_NESTING {\n        fatal(frame.vector);\n    }\n    if depth == MAX_NESTING {",
     "    if depth > MAX_NESTING + 1000 {\n        fatal(frame.vector);\n    }\n    if depth == MAX_NESTING + 1000 {",
     ["TST-M2-EXC-NESTED"], "nesting limit effectively removed"),
    ("M05", "kernel/src/mm/pmm.rs",
     "            p.set_bit(frame, true);\n            p.free -= 1;", "            p.set_bit(frame, true);",
     ["TST-M2-PMM-COUNTS"], "free counter not decremented on allocation"),
    ("M06", "kernel/src/mm/pmm.rs",
     "    if !p.get_bit(f) {\n        return Err(PmmError::NotAllocated);\n    }", "",
     ["TST-M2-PMM-DOUBLE-FREE"], "double-free detection removed"),
    # PMM-COUNTS caught this while the boot left the first MiB's frames unallocated; since the
    # scheduler reserves its tables at init (WP-31) the boot itself consumes those frames under
    # the mutant and the test's 1024 frames all come from above 1 MiB (mutants run
    # 39144910448: killed by TST-M1-BOOT and PMM-EXHAUST instead). The declaration follows the
    # cases that see the defect now.
    ("M07", "kernel/src/mm/pmm.rs",
     "const LOW_RESERVED: u64 = 1 << 20; // 1 MiB", "const LOW_RESERVED: u64 = 0; // 1 MiB",
     ["TST-M1-BOOT", "TST-M2-PMM-EXHAUST"], "first MiB handed out"),
    # Removing enable_wp()/enable_nxe() was equivalent on this firmware: OVMF enters the kernel
    # with CR0.WP = 1 and IA32_EFER.NXE = 1 already (mutation run 39098959577). vmm_wp now clears
    # WP before relying on the kernel's enable_wp, so M08 is detectable; for NX the detectable
    # defect is a writable section mapped executable (M09).
    ("M08", "kernel/src/arch/x86_64/paging.rs",
     "const CR0_WP: u64 = 1 << 16;", "const CR0_WP: u64 = 0;",
     ["TST-M2-VMM-WP", "TST-M2-VMM-SWITCH"], "enable_wp a no-op (WP bit constant zeroed); the test clears WP first, so firmware state cannot mask it"),
    ("M09", "kernel/src/mm/vmm.rs",
     "            rw += 1;\n            WRITE | NX", "            rw += 1;\n            WRITE",
     ["TST-M2-VMM-NX", "TST-M2-VMM-SWITCH"], ".data/.bss executable (NX dropped)"),
    ("M10", "kernel/src/mm/vmm.rs",
     "    space.map_range(base, base, hdr_len, NX)?;", "    space.map_range(base, base, hdr_len, WRITE | NX)?;",
     ["TST-M2-VMM-SWITCH"], "image headers writable"),
    ("M11", "kernel/src/mm/vmm.rs",
     "            0 // present, read-only, executable", "            WRITE",
     ["TST-M2-VMM-WP", "TST-M2-VMM-SWITCH"], ".text writable"),
    ("M12", "kernel/src/mm/vmm.rs",
     "        let mut lo = start.max(PAGE_4K);", "        let mut lo = start;",
     ["TST-M2-VMM-SWITCH"], "null page identity-mapped"),
    ("M13", "kernel/src/mm/vmm.rs",
     "    let base = guard + PAGE_4K;", "    let base = guard;",
     ["TST-M2-VMM-SWITCH"], "guard page mapped as stack"),
    ("M14", "kernel/src/mm/vmm.rs",
     "    let reclaimed_frames = pmm::reclaim_boot_services(bi, (image_base, image_end));",
     "    let reclaimed_frames = 0 * image_end;",
     ["TST-M2-VMM-SWITCH"], "boot-services memory never reclaimed"),
    ("M15", "kernel/src/arch/x86_64/apic.rs",
     "pub fn eoi() {\n    write(REG_EOI, 0);\n}", "pub fn eoi() {}",
     ["TST-M2-IRQ-EOI", "TST-M2-TIMER-TICKS"], "EOI never written"),
    ("M16", "kernel/src/arch/x86_64/apic.rs",
     "    write(REG_LVT_TIMER, u32::from(vector) | LVT_TIMER_PERIODIC);", "    write(REG_LVT_TIMER, u32::from(vector));",
     ["TST-M2-TIMER-TICKS"], "timer one-shot instead of periodic"),
    ("M17", "kernel/src/arch/x86_64/apic.rs",
     "    elapsed * 100\n}", "    elapsed * 10\n}",
     ["TST-M2-TIMER-TICKS"], "calibration off by 10x"),
    ("M18", "kernel/src/arch/x86_64/apic.rs",
     "    // Software-enable first: while disabled, LVT mask bits are forced to 1 (§11.4.7.2).\n    write(REG_SVR, SVR_ENABLE | u32::from(spurious_vector));",
     "    // Software-enable first: while disabled, LVT mask bits are forced to 1 (§11.4.7.2).\n    write(REG_SVR, SVR_ENABLE | 0xFE);",
     ["TST-M2-SPURIOUS"], "wrong spurious vector programmed"),
    ("M19", "kernel/src/arch/x86_64/irq.rs",
     "    apic::eoi();\n    DEPTH[cpu].fetch_sub(1, Ordering::Relaxed);", "    apic::eoi();",
     ["TST-M2-TIMER-TICKS", "TST-M2-IRQ-EOI"], "depth counter never decremented"),
    ("M20", "kernel/src/arch/x86_64/pic.rs",
     "        outb(MASTER_DATA, 0xFF);\n        outb(SLAVE_DATA, 0xFF);", "        outb(MASTER_DATA, 0xFE);\n        outb(SLAVE_DATA, 0xFF);",
     ["TST-M1-BOOT"], "IRQ0 left unmasked on the PIC"),
    ("M21", "kernel/src/sync.rs",
     "        self.lock.holder.store(FREE, Ordering::Release);\n        arch::interrupts::restore(self.interrupts_were_enabled);",
     "        self.lock.holder.store(FREE, Ordering::Release);",
     ["TST-M2-LOCK-IRQSAVE"], "IF not restored when the guard drops"),
    ("M22", "kernel/src/sync.rs",
     "        let interrupts_were_enabled = arch::interrupts::save_and_disable();\n        let me = Self::me();",
     "        let interrupts_were_enabled = arch::interrupts::enabled();\n        let me = Self::me();",
     ["TST-M2-LOCK-IRQSAVE"], "lock taken without disabling interrupts"),
    ("M23", "kernel/src/sync.rs",
     "                Err(holder) if holder == me => {", "                Err(holder) if holder == me + 1000 => {",
     ["TST-M2-LOCK-REENTRY"], "re-entry detection removed (hangs; killed by timeout)"),
    ("M24", "kernel/src/arch/x86_64/acpi.rs",
     "    if !sums_to_zero(rsdp, 20) {", "    if sums_to_zero(rsdp, 20) {",
     ["TST-M1-BOOT", "TST-M2-VMM-SWITCH"], "RSDP checksum test inverted"),
    ("M25", "kernel/src/arch/x86_64/acpi.rs",
     "            1 if slen >= 12 => {", "            1 if slen >= 1200 => {",
     ["TST-M1-BOOT"], "I/O APIC entries ignored"),
    ("M26", "kernel/src/arch/x86_64/gdt.rs",
     "    if within(df.0, df.1) || within(DF_STACK.get() as u64, DF_STACK_SIZE as u64) {\n        \"df\"",
     "    if within(df.0, 0) {\n        \"df\"",
     ["TST-M2-EXC-DF", "TST-M2-VMM-GUARD"], "stack diagnostics never name the #DF stack"),
    ("M27", "kernel/src/boot/stub.rs",
     "            .or_else(|| efi::find_configuration_table(st, &efi::ACPI_10_TABLE_GUID))\n            .unwrap_or(0)",
     "            .map(|_| 0u64)\n            .unwrap_or(0)",
     ["TST-M1-BOOT"], "RSDP never handed to the kernel"),
    ("M28", "kernel/src/arch/x86_64/ioapic.rs",
     "        write(base, low, read(base, low) | REDIR_MASKED);", "        write(base, low, read(base, low) & !REDIR_MASKED);",
     ["TST-M1-BOOT"], "I/O APIC entries unmasked instead of masked"),
    ("M29", "kernel/src/arch/x86_64/trap.rs",
     "    if frame.vector == BREAKPOINT {\n        NESTING.fetch_sub(1, Ordering::Relaxed);\n        return;\n    }", "",
     ["TST-M2-EXC-BP"], "#BP made fatal"),
    # ---- M3 (WP-22): scheduler, objects, syscalls, loader, memory, SMP, storage, files ----
    ("M30", "kernel/src/sched/mod.rs",
     "        t.slice = t.slice.saturating_sub(1);\n        if t.slice == 0 {",
     "        if t.slice == 0 {",
     ["TST-M3-PREEMPT", "TST-M3-LOCK-CONTENTION"], "time slice never expires (no preemption)"),
    ("M31", "kernel/src/sched/mod.rs",
     "                if prio < bp || (prio == bp && t.last_pick < bt.last_pick) {",
     "                if t.last_pick < bt.last_pick {",
     ["TST-M3-PRIORITY-ORDER"], "priorities ignored by pick_next (round-robin only)"),
    ("M32", "kernel/src/sched/mod.rs",
     "                p.threads -= 1;\n                if p.threads == 0 {",
     "                if p.threads == 0 {",
     ["TST-M1-BOOT", "TST-M3-USER-SYSCALL"], "a process never finishes (thread count not decremented)"),
    ("M33", "kernel/src/sched/mod.rs",
     "                _ => t.wake_tokens = t.wake_tokens.saturating_add(1),",
     "                _ => {}",
     ["TST-M3-BLOCK-WAKE"], "a wake-up before the block is lost (no token)"),
    ("M34", "kernel/src/syscall/mod.rs",
     "        let ep = endpoint_of(t.get(h, Rights::WRITE).map_err(handle_err)?)?;",
     "        let ep = endpoint_of(t.get(h, Rights(0)).map_err(handle_err)?)?;",
     ["TST-M3-RIGHTS-DENIED"], "SECURITY: channel_write ignores the WRITE right"),
    ("M35", "kernel/src/object/handle.rs",
     "        s.generation = match s.generation.wrapping_add(1) {\n            0 => 1,\n            g => g,\n        };\n        self.live -= 1;",
     "        self.live -= 1;",
     ["TST-M3-CLOSED-HANDLE"], "a closed handle's slot keeps its generation (stale handle accepted)"),
    ("M36", "kernel/src/syscall/mod.rs",
     "    if len > MSG_MAX_BYTES as u64 || nh > MSG_MAX_HANDLES as u64 {",
     "    if nh > MSG_MAX_HANDLES as u64 {",
     ["TST-M3-IPC-OVERSIZE"], "oversize message accepted by channel_write"),
    # The USER-bit half of this check is equivalent today (no supervisor page lies in the user
    # range: the kernel image is below USER_BASE, everything else in the higher half — mutants
    # run 39116036466 showed it), so the mutant drops the WRITE half, which a syscall writing
    # into a read-only user page would expose as a kernel #PF.
    ("M37", "kernel/src/syscall/mod.rs",
     "            Some(f) if f & arch::paging::USER != 0 && (!write || f & arch::paging::WRITE != 0) => {}",
     "            Some(f) if f & arch::paging::USER != 0 => {}",
     ["TST-M3-PATH-INVALID"], "a syscall may write into a read-only user page (WRITE bit not checked)"),
    ("M38", "kernel/src/loader/elf.rs",
     "        if s.flags & 0x3 == 0x3 {\n            return Err(ElfError::WritableExecutable);\n        }",
     "",
     ["TST-M3-ELF-WX"], "W^X not enforced on PT_LOAD segments"),
    ("M39", "kernel/src/loader/elf.rs",
     "            if lo < ohi && olo < hi {\n                return Err(ElfError::SegmentOverlap);\n            }",
     "",
     ["TST-M3-ELF-MALFORMED"], "overlapping segments accepted"),
    ("M40", "kernel/src/mm/vmm.rs",
     "    let virt = w.next;\n    let mut page = start;",
     "    let virt = start;\n    let mut page = start;",
     ["TST-M1-BOOT", "TST-M3-BLK-USER-CR3"], "MMIO mapped at its physical address again (CI run 39110182649 regression)"),
    ("M41", "kernel/src/mm/vmm.rs",
     "    paging::invlpg(virt);\n    crate::arch::tlb::shootdown(virt, PAGE_4K);\n    Ok(phys)",
     "    paging::invlpg(virt);\n    Ok(phys)",
     ["TST-M3-TLB-SHOOTDOWN"], "unmap_page does not tell the other CPUs"),
    ("M42", "kernel/src/arch/x86_64/tlb.rs",
     "            flush_range(addr, len);\n            SERVED.fetch_add(1, Ordering::Relaxed);",
     "            SERVED.fetch_add(1, Ordering::Relaxed);",
     ["TST-M3-TLB-SHOOTDOWN"], "a served shootdown request flushes nothing"),
    ("M43", "kernel/src/sched/mod.rs",
     "        owns_stack: true,\n        cpu: cpu as u8,",
     "        owns_stack: true,\n        cpu: me() as u8,",
     ["TST-M3-SMP-ONLINE"], "spawn_on places the thread on the caller's CPU"),
    ("M44", "kernel/src/arch/x86_64/mod.rs",
     "    unsafe { asm!(\"mov {}, gs:[16]\", out(reg) id, options(nostack, readonly, preserves_flags)) };\n    id as u32",
     "    unsafe { asm!(\"mov {}, gs:[16]\", out(reg) id, options(nostack, readonly, preserves_flags)) };\n    (id & 0) as u32",
     ["TST-M3-SMP-ONLINE", "TST-M3-LOCK-CONTENTION"], "every CPU believes it is CPU 0"),
    ("M45", "kernel/src/drivers/virtio_blk.rs",
     "            .is_none_or(|e| e > self.info.capacity_sectors)",
     "            .is_none_or(|e| e > self.info.capacity_sectors + 8)",
     ["TST-M3-BLK-READ"], "reads past the capacity accepted"),
    ("M46", "kernel/src/fs/fat32.rs",
     "        for k in (0..self.fats).rev() {\n            let sector = u64::from(self.reserved + k * self.fat_sectors) + (off / SECTOR) as u64;",
     "        for k in 0..1 {\n            let sector = u64::from(self.reserved + k * self.fat_sectors) + (off / SECTOR) as u64;",
     ["TST-M3-FILE-ROUNDTRIP", "TST-M3-FD-LEAK", "TST-M3-FAT32-PERSIST"],
     "only the first FAT is updated (fsck on an image with files left: FATs differ)"),
    ("M47", "kernel/src/fs/fat32.rs",
     "        let freed = if e.first >= 2 {\n            self.free_chain(e.first)?\n        } else {\n            0\n        };",
     "        let freed = 0;",
     ["TST-M3-FAT32-WRITE"], "unlink leaks the cluster chain"),
    ("M48", "kernel/src/fs/vfs.rs",
     "    if path.is_empty() || path.len() > PATH_MAX || path[0] != b'/' || !path.is_ascii() {",
     "    if path.is_empty() || path.len() > PATH_MAX || !path.is_ascii() {",
     ["TST-M3-PATH-INVALID"], "relative paths accepted"),
    # Unknown open flags are refused twice with the same ABI answer (sys_open and vfs::open
    # both map to ERR_INVALID), so removing either check alone is an equivalent mutant (mutants
    # runs 39120514522 and 39122407455); the defect seeded here is in the rights an open
    # handle receives instead.
    ("M49", "kernel/src/syscall/mod.rs",
     "    if flags & vfs::O_WRITE != 0 {\n        rights = Rights(rights.0 | Rights::WRITE.0);\n    }",
     "    rights = Rights(rights.0 | Rights::WRITE.0);",
     ["TST-M3-FILE-ROUNDTRIP"], "every open handle gets the WRITE right (read-only open can write)"),
    # ---- M4 (WP-31): services and their authority; killers are M4 cases ----
    ("M50", "kernel/src/syscall/mod.rs",
     "            Some(d) if sched::ticks() >= d => break Err(ERR_TIMED_OUT),",
     "            Some(d) if sched::ticks() >= d.saturating_mul(1000) => break Err(ERR_TIMED_OUT),",
     ["TST-M4-WAIT-TIMEOUT"], "object_wait_many's timeout never expires"),
    ("M51", "kernel/src/object/token.rs",
     "        self.revoked.store(true, Ordering::Release);",
     "        self.revoked.store(false, Ordering::Release);",
     ["TST-M4-TOKEN-OBJECTS", "TST-M4-SESSION-LOCK"], "token_revoke is a no-op"),
    ("M52", "kernel/src/object/token.rs",
     "        self.expires != 0 && now >= self.expires",
     "        self.expires != 0 && now >= self.expires.saturating_add(1_000_000)",
     ["TST-M4-TOKEN-OBJECTS"], "a token expires 1000 s late"),
    ("M53", "kernel/src/syscall/mod.rs",
     "        Object::Authority(_) => {}\n        _ => return Err(ERR_ACCESS),\n    }\n    let token = Arc::new(",
     "        _ => {}\n    }\n    let token = Arc::new(",
     ["TST-M4-WAIT-TIMEOUT"], "SECURITY: any handle mints tokens (the authority check removed; the waiter app probes it)"),
    ("M54", "kernel/src/object/mod.rs",
     "            Object::Nic(_) => 7,", "            Object::Nic(_) => 8,",
     ["TST-M4-DHCP", "TST-M4-NET-LINK"], "handle_type reports the interface as a keyboard (the manager misroutes it)"),
    ("M55", "kernel/src/drivers/virtio_net.rs",
     "            self.stats.tx_busy += 1;\n            return Err(NetError::Busy);",
     "            self.stats.tx_busy += 1;\n            return Ok(());",
     ["TST-M4-NET-LIMITS"], "a full transmit ring drops the frame silently instead of Busy"),
    ("M56", "kernel/src/net.rs",
     "    while polled < 8 {", "    while polled < 0 {",
     ["TST-M4-KBD-SCANCODES"], "the keyboard is never polled"),
    ("M57", "kernel/src/diag.rs",
     "    for _ in 0..16 {", "    for _ in 0..0 {",
     ["TST-M4-SHELL-SVC", "TST-M4-SHELL-LOGIN"], "the console is never polled"),
    ("M58", "kernel/src/syscall/mod.rs",
     "    rec[24..32].copy_from_slice(&pmm.managed_frames.to_le_bytes());",
     "    rec[24..32].copy_from_slice(&pmm.free_frames.to_le_bytes());",
     ["TST-M4-SHELL-SVC"], "system_info reports the free frames as the total"),
    ("M59", "kernel/src/fs/vfs.rs",
     "            if e.is_dir() {\n                put(b\"D \");", "            if false {\n                put(b\"D \");",
     ["TST-M4-SHELL-SVC"], "dir_list lists directories as files"),
    ("M60", "kernel/src/syscall/mod.rs",
     "                | Object::Serial(_)\n                | Object::Mouse(_) => {}",
     "                | Object::Serial(_)\n                | Object::Mouse(_)\n                | Object::Vmo(_) => {}",
     ["TST-M4-WAIT-TIMEOUT"], "object_wait_many accepts a VMO"),
    ("M61", "kernel/src/services.rs",
     "    if crate::diag::present() {\n        initial.push(Entry {",
     "    if !crate::diag::present() {\n        initial.push(Entry {",
     ["TST-M4-SHELL-SVC", "TST-M1-BOOT"], "the console is handed to the manager only when absent"),
    ("M62", "user/apps/svcmgr/src/main.rs",
     "            b\"auth\" => [\n                (self.authority, ALL_RIGHTS),",
     "            b\"auth\" => [\n                (None, ALL_RIGHTS),",
     ["TST-M4-LOGIN"], "SECURITY: the authority is never handed to auth"),
    ("M63", "user/apps/svcmgr/src/main.rs",
     "                } else if self.services[i].deps & !ready == 0 {\n                    self.start(i, now);",
     "                } else {\n                    self.start(i, now);",
     ["TST-M4-SVC-ORDER"], "dependents start before their dependencies are ready"),
    # Re-anchored on the watchdog's deeper nesting and the forced kill of a service hung before
    # READY (WP-40, services.md v1.8): the whole timeout arm is dropped but the disarm.
    ("M64", "user/apps/svcmgr/src/main.rs",
     "                        State::Starting => {\n                            self.services[i].state = State::Failed;\n                            self.services[i].deadline = None;\n                            self.close_chan(i);\n                            // A cooperative service exits on the close; one hung before READY\n                            // never reads its channel, so it is forced after the grace (v1.8).\n                            if self.services[i].process.is_some() {\n                                self.services[i].kill_at = Some(now.saturating_add(STOP_GRACE));\n                            }\n                        }",
     "                        State::Starting => {\n                            self.services[i].deadline = None;\n                        }",
     ["TST-M4-SVC-TIMEOUT"], "a readiness timeout is ignored"),
    ("M65", "user/apps/svcmgr/src/main.rs",
     "        if s.restart_on_failure && s.restarts < s.max_restarts {",
     "        if s.restart_on_failure {",
     ["TST-M4-SVC-RESTART"], "the restart limit is ignored (never given up)"),
    ("M66", "user/apps/svcmgr/src/main.rs",
     "            s.deadline = Some(now.saturating_add(s.backoff << shift));",
     "            s.deadline = Some(now.saturating_add(s.backoff));",
     ["TST-M4-SVC-RESTART"], "the backoff does not double"),
    ("M67", "user/apps/svcmgr/src/main.rs",
     "            Some(j) if self.services[i].deps & (1 << j) == 0 => out.put(b\"ERR ACCESS\"),",
     "            Some(j) if self.services[i].deps & (1 << j) == 0 && false => out.put(b\"ERR ACCESS\"),",
     ["TST-M4-SHELL-SVC"], "SECURITY: a service connects to any service, declared or not"),
    ("M68", "user/apps/authd/src/main.rs",
     "        let ok = ct_eq(&dk, &u.hash);", "        let ok = ct_eq(&dk, &u.hash) || !dk.is_empty();",
     ["TST-M4-LOGIN", "TST-M4-SHELL-LOGIN"], "SECURITY: any password is accepted"),
    ("M69", "user/apps/authd/src/main.rs",
     "        if self.fails < MAX_FAILS {", "        if self.fails < MAX_FAILS + 1000 {",
     ["TST-M4-LOGIN"], "SECURITY: the attempt limit never delays"),
    ("M70", "user/apps/authd/src/main.rs",
     "    fn close_session(&mut self, slot: usize) {\n        let s = &mut self.sessions[slot];\n        libnawah::token_revoke(s.token);",
     "    fn close_session(&mut self, slot: usize) {\n        let s = &mut self.sessions[slot];",
     ["TST-M4-SESSION-LOCK"], "SECURITY: LOGOUT does not revoke the token"),
    ("M71", "user/apps/configd/src/main.rs",
     "        if current != expected {\n            out.put(b\"ERR VERSION \");",
     "        if false {\n            out.put(b\"ERR VERSION \");",
     ["TST-M4-CONFIG-CAS"], "the compare-and-set ignores the expected version"),
    ("M72", "user/apps/configd/src/main.rs",
     "                    if let Some(cached) = st.clients[ci].cache.iter().find(|e| e.rid == rid) {",
     "                    if let Some(cached) = st.clients[ci].cache.iter().find(|e| e.rid == rid && false) {",
     ["TST-M4-CONFIG-RETRY"], "a repeated request_id is applied again"),
    ("M73", "user/apps/configd/src/main.rs",
     "            DEVICE => admin || token.perms & perm::CONFIG_WRITE != 0,",
     "            DEVICE => true,",
     ["TST-M4-AUTHZ-DENIED"], "SECURITY: any token may write the device store"),
    ("M74", "user/apps/configd/src/main.rs",
     "                    (Some(POLICY), &b\"policy\"[..]),\n                    (user_store, b\"user\"),",
     "                    (user_store, &b\"user\"[..]),\n                    (Some(POLICY), b\"policy\"),",
     ["TST-M4-POLICY-PRECEDENCE"], "the user value takes precedence over the policy"),
    ("M75", "user/apps/configd/src/main.rs",
     "            if h != 0 && libnawah::channel_write(h, &msg[..len], &[]) != 0 {",
     "            if h != 0 && libnawah::channel_write(h, &msg[..len.min(7)], &[]) != 0 {",
     ["TST-M4-CONFIG-NOTIFY"], "subscribers get a truncated CHANGED notification"),
    ("M76", "user/apps/netd/src/main.rs",
     "        let c = checksum(&[&self.tx_frame[o..o + 20]]);", "        let c: u16 = 0;",
     ["TST-M4-DHCP"], "IPv4 packets go out without a header checksum"),
    ("M77", "user/apps/netd/src/main.rs",
     "        self.allow_internet || self.on_link(ip) || ip == self.gateway",
     "        true || self.on_link(ip) || ip == self.gateway",
     ["TST-M4-NET-NO-INTERNET"], "SECURITY: the no-internet policy is not applied"),
    ("M78", "user/apps/netd/src/main.rs",
     "            if now < due || c.snd_una == c.snd_nxt {", "            if true {",
     ["TST-M4-TCP-RETRANSMIT"], "the retransmission timer never fires"),
    ("M79", "user/apps/netd/src/main.rs",
     "                if !c.retransmitted {\n                    let r = now.saturating_sub(c.sent_at);",
     "                if true {\n                    let r = now.saturating_sub(c.sent_at);",
     ["TST-M4-TCP-RETRANSMIT"], "an RTT sample is taken from a retransmitted segment (Karn's rule dropped)"),
    ("M80", "user/apps/sh/src/main.rs",
     "                            self.ask(chan, &req[..7 + n], &[t], out);",
     "                            self.ask(chan, &req[..7 + n], &[], out);",
     ["TST-M4-SHELL-LOGIN"], "the shell sends a protected request without the session token"),
    ("M81", "user/apps/sh/src/main.rs",
     "            out[n] = b'@';", "            out[n] = b'#';",
     ["TST-M4-SHELL-LOGIN"], "the prompt does not show the session's user"),
    # ---- M5 gate (WP-38): display, input, session, ui, text. The 2026-10-19 pre-gate review's
    # findings (WP-43) each get the mutant that removes the fix, so the test that proved the
    # fix proves it can see the fix gone. `security` names a mutant that must not survive
    # whatever the ratio (security_of).
    ("M82", "user/apps/displayd/src/main.rs",
     "                if !self.clients[ci].narrator {\n                    out.put(b\"ERR ACCESS\");\n                } else if self.narrator.is_some_and(|n| n != ci) {",
     "                if self.narrator.is_some_and(|n| n != ci) {",
     ["TST-M5-NARRATOR-AUTHORITY"], "SECURITY: any client may become the narrator (WP-43 M2 undone)"),
    ("M83", "user/apps/displayd/src/main.rs",
     "                if self.surfaces.iter().filter(|s| used(s)).count() >= CLIENT_SURFACES {",
     "                if self.surfaces.iter().filter(|s| used(s)).count() > CLIENT_SURFACES {",
     ["TST-M5-CLIENT-LIMITS"], "SECURITY: a client gets one surface more than its share (WP-43 S-7, boundary)"),
    ("M84", "user/apps/displayd/src/main.rs",
     "                if mine >= CLIENT_WINDOWS {\n                    out.put(b\"ERR LIMIT\");\n                    return false;\n                }",
     "",
     ["TST-M5-CLIENT-LIMITS"], "SECURITY: no per-client window limit (WP-43 S-7 undone)"),
    ("M85", "user/apps/displayd/src/main.rs",
     "const SESSION_RESERVE: usize = 2;", "const SESSION_RESERVE: usize = 0;",
     ["TST-M5-CLIENT-LIMITS"], "SECURITY: no surfaces or windows kept for the session (WP-43 S-7)"),
    ("M86", "user/apps/displayd/src/main.rs",
     "        if !self.visible(wi) {\n            return false;\n        }\n        let area = w.client().intersect(self.screen);",
     "        let area = w.client().intersect(self.screen);",
     ["TST-M5-LIST-HASH-HELD"], "SECURITY: LIST hashes a held or minimised window's place (WP-43 M3 undone)"),
    ("M87", "user/apps/displayd/src/main.rs",
     "        if !self.locked {\n            self.composed += 1;\n        }",
     "        self.composed += 1;",
     ["TST-M5-LIST-HASH-HELD"], "SECURITY: STATUS counts the held screen's redraws, one per key typed (WP-43 M3 undone)"),
    ("M88", "user/apps/sessiond/src/main.rs",
     "                if self.dialog.element(i).role != Role::Password {\n                    self.announce(b\"change\", Some(i));\n                }",
     "                self.announce(b\"change\", Some(i));",
     ["TST-M5-AUTH-INPUT-ISOLATED"], "SECURITY: the password field announces every keystroke (WP-43 M2 undone)"),
    ("M89", "user/apps/sessiond/src/main.rs",
     "        self.take_keyboard();\n        if self.owner != Owner::Session {\n            self.elevate_end(b\"ERR UNAVAILABLE\", now);\n            return;\n        }\n        let mut r = [0u8; 64];\n        self.display_call(b\"LOCKED\", &[], &mut r);\n        self.show(Screen::Elevate, None);",
     "        let mut r = [0u8; 64];\n        self.display_call(b\"LOCKED\", &[], &mut r);\n        self.show(Screen::Elevate, None);\n        self.take_keyboard();\n        if self.owner != Owner::Session {\n            self.elevate_end(b\"ERR UNAVAILABLE\", now);\n            return;\n        }",
     ["TST-M5-ELEVATE"], "SECURITY: the elevation prompt is shown before the keyboard is taken (WP-41 S1 undone, order swapped)"),
    ("M90", "user/apps/inputd/src/main.rs",
     "                if name == b\"display\" && self.clients[ci].ident() != b\"display\" {\n                    out.put(b\"ERR ACCESS\");\n                    return;\n                }",
     "",
     ["TST-M5-INPUT-NAME-RESERVED"], "SECURITY: any client may register the name `display` (WP-43 S-5 undone)"),
    ("M91", "user/libui/src/lib.rs",
     "                        if e.role == Role::Password {\n                            s[..e.text_len].fill(BULLET);\n                        }",
     "",
     ["TST-M5-UI-UNIT"], "SECURITY: a password field draws its characters instead of bullets"),
    # ---- M5 gate, phase 2 (WP-38, owner-approved table of 2026-10-28): 30 mutants over the
    # six categories (check removal <= 6, condition flip <= 6, boundary shift <= 5, constant
    # <= 4, assignment drop <= 4, order swap >= 5). Replacements approved for the original
    # M99, M104, M110, M112, M113 and M120 sites, whose first forms were equivalent, absent
    # from the code, or would not compile; each stays in its file and category.
    ("M92", "user/apps/displayd/src/main.rs",
     "        !w.minimized && (!self.locked || self.clients[w.owner].session)\n    }\n\n    /// Whether the client area",
     "        w.minimized && (!self.locked || self.clients[w.owner].session)\n    }\n\n    /// Whether the client area",
     ["TST-M5-WINDOW-STATES"], "visible() inverted: minimised windows shown, shown ones hidden (condition flip)"),
    # M93 was `cyclable()`'s lock guard (check removal). It is EQUIVALENT: cyclable is reached
    # only from the Alt+Tab handler in on_key, which runs only while displayd holds the keyboard
    # -- i.e. while unlocked, where `!self.locked` is already true. No test can distinguish it,
    # and the lock-holds-windows property is enforced by visible() (M86, M92). Dropped rather
    # than padded with a redundant mutant (run 41232332567, 2026-10-31).
    # The first form `(0..k)` -> `(0..=k)` was equivalent: j==k is the window itself, for which
    # `ow.owner == w.owner` holds, so `.all()` is unchanged (survived every test, run 41232332567,
    # 2026-10-31). `(1..k)` skips the topmost window instead: a top window of another client that
    # covers this one is no longer seen, so owns_client_area wrongly reports the area owned and
    # LIST hashes it rather than `-`.
    ("M94", "user/apps/displayd/src/main.rs",
     "        (0..k).all(|j| {\n            let o = self.order[j];",
     "        (1..k).all(|j| {\n            let o = self.order[j];",
     ["TST-M5-LIST-HASH-HELD"], "owns_client_area skips the topmost window, so a covered client area reads as its own (boundary shift)"),
    ("M95", "user/apps/displayd/src/main.rs",
     "        for si in 0..MAX_SURFACES {\n            if self.surfaces[si].used && self.surfaces[si].owner == ci {\n                self.destroy_surface(si);\n            }\n        }\n        if self.clients[ci].unresponsive {",
     "        if self.clients[ci].unresponsive {",
     ["TST-M5-WINDOW-STATES"], "SECURITY: a gone client's surfaces are kept mapped (assignment drop: the destroy loop)"),
    ("M96", "user/apps/displayd/src/main.rs",
     "const CLIENT_WINDOWS: usize = 4;", "const CLIENT_WINDOWS: usize = 5;",
     ["TST-M5-CLIENT-LIMITS"], "SECURITY: one window over the share (constant)"),
    # M97 was LOGOUT's `self.locked = true;` (order swap: the hold first). It is EQUIVALENT:
    # the session sends LOGOUT only from the lock screen (both sign_out callers run in
    # State::Locked), after LOCKED on the same channel (re-sent first on a reconnect), and
    # displayd starts locked when a session is in its manifest and re-locks when the session is
    # lost (main.rs 1102). So `locked` is already true whenever LOGOUT arrives and the line is
    # defence in depth with no reachable effect. Dropped (survived every test, run 41232332567).
    ("M98", "user/apps/sessiond/src/main.rs",
     "        self.state = State::Locked;\n        if self.elevation.is_some() {\n            self.elevate_end(b\"ERR CANCELLED\", now);\n            self.want_display = false;\n        }\n        self.changes += 1;",
     "        if self.elevation.is_some() {\n            self.elevate_end(b\"ERR CANCELLED\", now);\n            self.want_display = false;\n        }\n        self.changes += 1;\n        self.state = State::Locked;",
     ["TST-M5-LOCK-SURVIVES", "TST-M5-ELEVATE"], "SECURITY: lock(): the state is set after the prompt ends, so ending the prompt releases the desktop in between (order swap)"),
    ("M99", "user/apps/sessiond/src/main.rs",
     "        let op = AuthOp::Login { name, len: nn };\n        let sent = self.auth_send(req.bytes(), false, op);",
     "        let op = AuthOp::Login { name, len: nn };\n        req.wipe();\n        let sent = self.auth_send(req.bytes(), false, op);",
     ["TST-M5-AUTH-INPUT-ISOLATED", "TST-M5-LOGIN-SCREEN"], "SECURITY: the sign-in request is wiped before it is sent: LOGIN goes out empty (order swap of wipe and send)"),
    # M100's first form dropped the stale-answer check `e.n == n` in elevate_answer. It was
    # EQUIVALENT: elevate_request refuses ERR BUSY while an administrator's answer is awaited,
    # so no answer can ever arrive while another elevation is current, and the check is defence
    # in depth with no reachable effect (survived run 41281612670). The guard that does the work
    # is mutated instead, same file and category (check removal, security).
    ("M100", "user/apps/sessiond/src/main.rs",
     "        if self.elevation.is_some() || self.elevate_answer_pending() {\n            return Some(b\"ERR BUSY\");",
     "        if self.elevation.is_some() {\n            return Some(b\"ERR BUSY\");",
     ["TST-M5-ELEVATE"], "SECURITY: a new elevation is accepted while an administrator's answer for an ended one is awaited (check removal; WP-41 C1 undone)"),
    ("M101", "user/apps/sessiond/src/main.rs",
     "        self.state = State::Locked;\n        if self.elevation.is_some() {",
     "        self.state = State::Locked;\n        if self.elevation.is_none() {",
     ["TST-M5-ELEVATE"], "SECURITY: the secure attention sequence no longer ends an elevation prompt (condition flip)"),
    # M102 was `self.elevate_seq += 1;` (assignment drop: every elevation numbered alike). It is
    # EQUIVALENT for the reason M100's first form was: the number is compared only by an answer
    # that cannot meet a newer elevation, ERR BUSY having refused it. Dropped (survived run
    # 41281612670); the BUSY guard is covered by M100.
    ("M103", "user/apps/sessiond/src/main.rs",
     "const RELEASE_WAIT: u64 = 1000;", "const RELEASE_WAIT: u64 = 0;",
     ["TST-M5-FOCUS-AFTER-RESTART", "TST-M5-LOCK-DISPLAY-DOWN", "TST-M5-ELEVATE"], "no wait before the keyboard is handed over (constant)"),
    ("M104", "user/apps/sessiond/src/main.rs",
     "                    if now >= deadline {\n                        return Err(ERR_TIMED_OUT);",
     "                    if now >= deadline.saturating_add(REQUEST_DEADLINE) {\n                        return Err(ERR_TIMED_OUT);",
     ["TST-M5-SESSION-DEADLINE", "TST-M5-SESSION-HANG"], "a service request times out after twice its deadline (boundary shift). The declared LOCK/UNLOCK-AUTH-HANG cases do not measure the deadline since auth went async (session.md v1.2); the request deadline is observed by SESSION-DEADLINE (window [4900,6000] ticks) and SESSION-HANG. Confirmed in the sweep of run 41232332567."),
    ("M105", "user/apps/sessiond/src/main.rs",
     "            // The screen is released only to an unlocked desktop; a lock keeps it held.\n            if self.state == State::Unlocked {",
     "            // The screen is released only to an unlocked desktop; a lock keeps it held.\n            if self.state == State::Locked {",
     ["TST-M5-ELEVATE", "TST-M5-LOCK-SURVIVES"], "SECURITY: ending a prompt releases the screen while locked and keeps it held when unlocked (condition flip)"),
    ("M106", "user/apps/inputd/src/main.rs",
     "        if &c.name[..c.name_len] == b\"session\" {\n            self.focus = None;\n        }\n        self.clients[ci] = NO_CLIENT;",
     "        self.clients[ci] = NO_CLIENT;",
     ["TST-M5-SESSION-LOSS"], "SECURITY: a lost session leaves the focus with whoever had it (check removal; input.md v2.2 undone)"),
    ("M107", "user/apps/inputd/src/main.rs",
     "                if let Some(s) = self.session_client() {\n                    // v2.2: the session owns the keyboard from here (the releases of Ctrl\n                    // and Alt included) until it names another owner — a window that\n                    // imitates the sign-in screen never sees the sequence or what follows.\n                    self.focus = Some(self.clients[s].id);\n                    self.deliver(s, b\"SAK\");\n                }",
     "                if let Some(s) = self.session_client() {\n                    self.deliver(s, b\"SAK\");\n                }",
     ["TST-M5-INPUT-ROUTE", "TST-M5-AUTH-INPUT-ISOLATED"], "SECURITY: the secure attention sequence tells the session but leaves the keyboard with the focused client (condition flip: the owner no longer changes)"),
    ("M108", "user/apps/inputd/src/main.rs",
     "                self.combo_armed = self.mods == (MOD_SHIFT | MOD_ALT);\n            } else {\n                self.mods &= !bit;",
     "                self.combo_armed = false;\n                if self.mods == (MOD_SHIFT | MOD_ALT) {\n                    self.toggle_layout();\n                }\n            } else {\n                self.mods &= !bit;",
     ["TST-M5-ARABIC-UI", "TST-M5-INPUT-ROUTE"], "the layout toggles on the press of the second modifier instead of on the release (order swap)"),
    ("M109", "user/apps/inputd/src/main.rs",
     "        } else if down {\n            // A real key press: not a clean Shift+Alt sequence.\n            self.combo_armed = false;\n        }",
     "        }",
     ["TST-M5-ARABIC-UI", "TST-M5-INPUT-ROUTE"], "a key pressed between Shift+Alt no longer disarms the toggle (assignment drop)"),
    ("M110", "user/apps/inputd/src/main.rs",
     "        let down = b & 0x80 == 0;", "        let down = b & 0x80 != 0;",
     ["TST-M5-INPUT-ROUTE"], "presses and releases swapped at the 0x80 bit (boundary shift)"),
    ("M111", "user/libui/src/lib.rs",
     "            KEY_TAB => return self.step(mods & MOD_SHIFT != 0),",
     "            KEY_TAB => return self.step(mods & MOD_SHIFT == 0),",
     ["TST-M5-UI-UNIT"], "Tab goes back and Shift+Tab forward (condition flip)"),
    ("M112", "user/libui/src/lib.rs",
     "            // A password field is described without its value (v1.1).\n            Role::TextField | Role::Value => {",
     "            // A password field is described without its value (v1.1).\n            Role::TextField | Role::Value | Role::Password => {",
     ["TST-M5-UI-UNIT"], "SECURITY: the narrator's description of a password field carries its value (check removal of the role exclusion)"),
    ("M113", "user/libui/src/lib.rs",
     "        let next = if back {\n            (pos + n - 1) % n\n        } else {\n            (pos + 1) % n\n        };",
     "        let next = if back {\n            (pos + n - 1) % n\n        } else {\n            (pos + 2) % n\n        };",
     ["TST-M5-UI-UNIT"], "Tab skips one element (boundary shift of the focus step)"),
    ("M114", "user/libui/src/lib.rs",
     "                let forward = (code == KEY_RIGHT) != rtl;",
     "                let forward = (code == KEY_RIGHT) == rtl;",
     ["TST-M5-UI-UNIT"], "Left and Right swapped between LTR and RTL (order swap of the cursor's direction)"),
    ("M115", "user/libnawah-text/src/bidi.rs",
     "                L => return 0,\n                R | AL => return 1,",
     "                L => return 1,\n                R | AL => return 0,",
     ["TST-M5-BIDI"], "the first strong character sets the opposite paragraph level (condition flip)"),
    # The first form (dropping the `u16::MAX` guard in first_strong_level) was equivalent on the
    # suite: without the guard i becomes 65535, the loop ends at `to` and returns `default`
    # anyway (survived locally, 2026-10-31).
    ("M116", "user/libnawah-text/src/bidi.rs",
     "            if ci == ES && ca == EN && cb == EN {\n                self.cls[i] = EN;\n            } else if ci == CS",
     "            if ci == CS",
     ["TST-M5-BIDI"], "rule W4 drops its ES branch: a European separator between digits stays a separator (check removal)"),
    ("M117", "user/libnawah-text/src/shape.rs",
     "pub const JT_U: u8 = 0;\npub const JT_R: u8 = 1;", "pub const JT_U: u8 = 1;\npub const JT_R: u8 = 0;",
     ["TST-M5-SHAPING"], "non-joining and right-joining types swapped (constant)"),
    ("M118", "user/libnawah-text/src/layout.rs",
     "                pen += adv;\n                g += 1;", "                g += 1;",
     ["TST-M5-SHAPING"], "the pen does not advance: every glyph at the same x (assignment drop)"),
    # The first form (`gid <= end` → `< end` in the glyph-class table) survived locally: no test
    # vector has a glyph at the last gid of a class range (2026-10-31).
    ("M119", "user/libnawah-text/src/font.rs",
     "                    if (u16_at(d, ends + mid * 2)? as u32) < cp {\n                        lo = mid + 1;",
     "                    if (u16_at(d, ends + mid * 2)? as u32) <= cp {\n                        lo = mid + 1;",
     ["TST-M5-GLYPHS"], "cmap format 4: a code point equal to a segment's end code falls into the next segment (boundary shift)"),
    ("M120", "user/libnawah-text/src/raster.rs",
     "const TOL: i64 = ONE / 64;", "const TOL: i64 = ONE * 64;",
     ["TST-M5-GLYPHS"], "flattening tolerance of 64 px: every curve becomes one chord (constant)"),
    ("M121", "user/libnawah-text/src/tables.rs",
     "    (0x28, 0x29, true),\n    (0x29, 0x28, false),", "    (0x28, 0x29, false),\n    (0x29, 0x28, false),",
     ["TST-M5-BIDI"], "`(` is no longer an opening bracket: the parenthesis pair never matches in N0 (check removal of the pair; the table keeps its size, [_; 128])"),
    # The kernel's M5 code and the manager's watchdog (WP-38 action of 2026-10-19: "kill,
    # watchdog"; PLAN.md asks for every M5 unit). Each killer asserts the effect directly: the
    # killer app's exit code, KILL-EDGES' per-case exit codes, the frame census after the
    # compositor stops, the mouse's PTR events and packet count, the watchdog's service states.
    ("M122", "kernel/src/syscall/mod.rs",
     "        if !e.rights.contains(Rights::WRITE) {\n            return Err(ERR_ACCESS);\n        }\n        p\n    };\n    if let Some(pid) = obj.pid() {",
     "        p\n    };\n    if let Some(pid) = obj.pid() {",
     ["TST-M5-PROCESS-KILL"], "SECURITY: process_kill needs no WRITE: a watcher's read-only duplicate kills (killer exits 0xE4)"),
    ("M123", "kernel/src/sched/mod.rs",
     "                State::Blocked | State::BlockedUntil { .. } | State::Sleeping { .. } => {\n                    t.state = State::Ready;",
     "                State::BlockedUntil { .. } | State::Sleeping { .. } => {\n                    t.state = State::Ready;",
     ["TST-M5-PROCESS-KILL"], "a kill does not wake a thread blocked without a deadline (ECHO in channel_read never dies: 0xE8)"),
    # The kill points of TST-M5-KILL-EDGES (d) and (f) make these races deterministic; (a) and
    # (b) pass under both mutants (ktest.rs says so), so only (d) and (f) see them.
    ("M124", "kernel/src/sched/mod.rs",
     "        // ever (review 2026-10-19, K1). The caller's wait loop sees `killed()` and returns.\n        if kill_pending(s, i) {\n            return None;\n        }\n",
     "        // ever (review 2026-10-19, K1). The caller's wait loop sees `killed()` and returns.\n",
     ["TST-M5-KILL-EDGES"], "a process killed just before it blocks blocks for ever (K1 undone for blocks: kill_at_block)"),
    ("M125", "kernel/src/sched/mod.rs",
     "                    p.exit_code = Some(p.kill.unwrap_or(code));",
     "                    p.exit_code = Some(code);",
     ["TST-M5-KILL-EDGES"], "a process killed inside exit reports its own code, read as a clean stop (K2 undone: kill_at_exit=0x55)"),
    # Zero height rather than no call, so `i` stays used and the mutant builds warning-free.
    ("M126", "kernel/src/display.rs",
     "    fill(&i, 0, 0, i.width, i.height, 0x000000);",
     "    fill(&i, 0, 0, i.width, 0, 0x000000);",
     ["TST-M5-LOCK-DISPLAY-DOWN"], "SECURITY: the frame is not cleared when the last VMO over it goes: a dead compositor's last picture stays through the lock (display.md v1.5 undone; clears=1 but lit, spy_px != 0)"),
    # `&& false` rather than `false`, so `mouse` stays used.
    ("M127", "kernel/src/net.rs",
     "        let dev = if mouse {\n            MOUSE_OBJECT.lock().clone()",
     "        let dev = if mouse && false {\n            MOUSE_OBJECT.lock().clone()",
     ["TST-M5-MOUSE"], "the mouse's bytes go to the keyboard ring (no PTR event, packets=0)"),
    ("M128", "user/apps/svcmgr/src/main.rs",
     "                } else if req == b\"PONG\" {\n                    // The service answered the watchdog PING; it is alive (v1.7).\n                    self.services[i].awaiting_pong = false;\n",
     "                } else if req == b\"PONG\" {\n",
     ["TST-M5-SVC-WATCHDOG"], "a PONG is ignored: a healthy watchdogged service is killed as hung (pong is not ready:0)"),
    ("M129", "user/apps/svcmgr/src/main.rs",
     "                        if hung {\n                            self.services[i].wd_deadline = None;\n                            self.services[i].killing = true;\n                            if let Some(p) = self.services[i].process {\n                                libnawah::process_kill(p);\n                            }\n",
     "                        if hung {\n                            self.services[i].wd_deadline = None;\n                            self.services[i].killing = true;\n",
     ["TST-M5-SVC-WATCHDOG"], "SECURITY: the watchdog finds a service hung but never kills it, so it is never restarted (hung is not given_up:1:131072)"),
    # ---- M6 (WP-45 red team): the boot-mode gate (boot.md v1.1); SECURITY, killer is the
    # release image's TST-M6-INTERACTIVE-BOOT, run by the M6 gate (TST-M6-MUTANTS, WP-90); the
    # anchor guard of TST-M0-005 keeps each anchor unique.
    # `|| true` rather than `true`, so `ecx` stays used and the mutant builds warning-free.
    ("M130", "kernel/src/arch/x86_64/fwcfg.rs",
     "    ecx & CPUID_ECX_HYPERVISOR != 0",
     "    ecx & CPUID_ECX_HYPERVISOR != 0 || true",
     ["TST-M6-INTERACTIVE-BOOT"], "SECURITY: hypervisor_present forced true: without the hypervisor bit fw_cfg is still read, so phase 5 (-cpu qemu64,-hypervisor with the key) prints hv=1|key=ok, m1_done and exits 33 (its line requires hv=0, exit 0)"),
    ("M131", "kernel/src/bootmode.rs",
     "        Some(_) => Key::Invalid,",
     "        Some(_) => Key::Ok,",
     ["TST-M6-INTERACTIVE-BOOT"], "SECURITY: any key value selects the self-test: phases 2 (selftest=0) and 6 (selftest=10) print key=ok and m1_done (forbidden) and exit 33, not 0"),
    # `|| true` rather than `true`, so the code after the diverging block stays reachable for
    # the compiler and the mutant builds warning-free.
    ("M132", "kernel/src/kmain.rs",
     "        if mode.selftest() {",
     "        if mode.selftest() || true {",
     ["TST-M6-INTERACTIVE-BOOT"], "SECURITY: the interactive boot takes the self-test exit: phase 1 prints m1_done (forbidden) and exits 33, not 0 by the lab's quit"),
    # ---- M6 (WP-64 purge, M135; WP-73 revocation, M137): a restarted session ends the lost one's windows before its sign-in
    # screen (session.md v1.7), and auth revokes the sessions of a lost `session` client (auth.md
    # v1.2); SECURITY. M133, M134 and M136 stay reserved for WP-71. M135 skips the purge (the
    # condition never holds, `purge_restarted` stays referenced so the mutant builds
    # warning-free). M137 keeps the count and its trace line but no longer closes the session.
    ("M135", "user/apps/sessiond/src/main.rs",
     "                if self.conn_n[DISPLAY] == 1 && !self.purge_restarted() {",
     "                if self.conn_n[DISPLAY] == 0 && !self.purge_restarted() {",
     ["TST-M5-SESSION-LOSS"], "SECURITY: the restarted session shows its sign-in screen without LOGOUT to the compositor: no session|purge line, the spy keeps its window and is not told LOGGED_OUT, so phase 2 reads spy_after=ready:… and windows=2, not stopped:0x0 and windows=1"),
    ("M137", "user/apps/authd/src/main.rs",
     "                self.close_session(s);",
     "                let _ = s;",
     ["TST-M6-TOKEN-REVOKE"], "SECURITY: auth forgets nothing when the session client is lost (the trace still says revoked=1): the dead session's token stays alive under auth's handle, so tokens_after=2|revoked=0 and failed=session_token, not tokens_after=1|revoked=1|failed=none"),
    # ---- M6 (WP-67): displayd's start-up hold fails closed (display.md v1.12); SECURITY.
    # M133, M134 and M136 are reserved for WP-71. The mutant keeps every trace line and changes only the
    # decision: held only for a valid listing naming `session`, so every LIST failure starts
    # unheld (the pre-v1.12 behaviour) behind a line that still says locked=1. The killer judges
    # the screen itself: HOLDS answers locked=0 and the injected key (press and release) reaches the window.
    ("M147", "user/apps/displayd/src/main.rs",
     "    Some(line.ends_with(b\"locked=1\"))",
     "    Some(line.starts_with(b\"display|hold|source=manifest\") && line.ends_with(b\"locked=1\"))",
     ["TST-M6-HOLD-FAIL-CLOSED"], "SECURITY: a LIST failure starts the screen unheld while the trace says locked=1: case=reply and case=too_long read holds=OK locked=0 (forbidden) and keys=2 (press and release both reach the window), not locked=1 and keys=0"),
    # ---- M6 (WP-64): the purge fails closed (session.md v1.7); SECURITY. A listing the
    # session cannot read is taken as "not restarted": the sign-in screen comes without LOGOUT.
    ("M150", "user/apps/sessiond/src/main.rs",
     "            None => (None, b\"list_failure\"),",
     "            None => return true,",
     ["TST-M6-PURGE-FAIL-CLOSED"], "SECURITY: a LIST the session cannot read skips the purge: sub-cases reply, no_session_line, bad_count, too_long and closed read logout=-|order=screen_only|ok=0 (closed: exit 0xe5, no LOGOUT), the list_failure trace appears 0 times, not 5, and failed= names those five"),
    # ---- M6 (WP-46): jobs (syscall.md v1.13 §5); SECURITY, killer TST-M6-JOB-KILL. M151 drops the
    # WRITE check every job call shares (job_of): `contains(NONE)` is always true, so the check
    # never fires and the line stays warning-free. M152 places syscall 20's child in the root
    # instead of the caller's job. M153 removes the locked dead-job check in spawn_user_with
    # (`if false`, so `process` stays used); process_spawn_in's early check hides it from user
    # space, so its killer is part 1 of the case (ktest job_spawn_dead).
    ("M151", "kernel/src/syscall/mod.rs",
     "    if !Rights::contains(e.rights, Rights::WRITE) {",
     "    if !Rights::contains(e.rights, Rights::NONE) {",
     ["TST-M6-JOB-KILL"], "SECURITY: a job handle without WRITE creates, kills and spawns into its job: the app's read-only duplicate is not refused, so phase 1 fails (jobs|phase=1|types=fail, exit 0xe4), not exit=0x4a"),
    ("M152", "kernel/src/syscall/mod.rs",
     "    let job = job.unwrap_or_else(sched::current_job);",
     "    let job = job.unwrap_or_else(crate::object::job::root);",
     ["TST-M6-JOB-KILL"], "SECURITY: process_spawn puts the child in the root, not the caller's job: the grandchild started inside job A escapes job_kill(A), so phase 5 fails (jobs|phase=5|kill=fail, exit 0xf4), not exit=0x4a"),
    ("M153", "kernel/src/sched/mod.rs",
     "        if process.object.as_ref().is_some_and(|o| o.job().dead()) {",
     "        if false {",
     ["TST-M6-JOB-KILL"], "SECURITY: a process enters a killed job when a kill lands after spawn's early check: job_spawn_dead's spawn starts (refused=0|…|ok=0, |ktest|fail|), not refused=1|ok=1"),
    # ---- M6 (WP-68): the manifest errors (services.md v1.13); M157 and M159 SECURITY. M157 and
    # M158 turn the refusal back into the pre-v1.13 `break`: the file is closed (a second close
    # follows, harmless) and what was read is parsed, so the manager answers OK 1. M159 keeps
    # system_path referenced (`false &&`), so the mutant builds warning-free.
    ("M157", "user/apps/svcmgr/src/main.rs",
     "                return Err(LoadError::TooLarge);",
     "                break;",
     ["TST-M6-MANIFEST-TOO-LARGE"], "SECURITY: a manifest of 4096 bytes or more is truncated and accepted: case=4097 and case=4096 read reply=OK 1 (forbidden), list=A:… and again=ERR LOADED (forbidden), ok=0, failed=4097,4096,"),
    ("M158", "user/apps/svcmgr/src/main.rs",
     "                    return Err(LoadError::Io);",
     "                    break;",
     ["TST-M6-MANIFEST-TOO-LARGE"], "a manifest whose read fails at byte 1024 is accepted from what was read: case=io reads reply=OK 1 (forbidden), fired=1, again=ERR LOADED (forbidden), ok=0, failed=io,"),
    ("M159", "user/apps/svcmgr/src/main.rs",
     "            } else if !system_path(path) {",
     "            } else if false && !system_path(path) {",
     ["TST-M6-LOAD-OUTSIDE-SYSTEM"], "SECURITY: LOAD reads outside /SYSTEM/: case=outside reads reply=OK 1|started=1|ok=0 (forbidden reply=OK), the later LOADs answer ERR LOADED (forbidden), failed=outside,dotdot,dep_name,system,"),
    # ---- M6 (WP-77): displayd's boot channel keeps serving (display.md v1.13); killer
    # TST-M6-DISPLAYD-BOOT-LOOP; neither is SECURITY. M160 puts back the pre-v1.13 `Err(_) => {}`
    # for the discard only (`Err(ERR_BUFFER_TOO_SMALL) | Err(ERR_SHOULD_WAIT) => {}`, the 0xE8 arm
    # kept, so it builds warning-free). M161
    # removes the STOP arm of session_in_manifest: STOPPED falls to reason=error.
    ("M160", "user/apps/displayd/src/main.rs",
     "                Err(ERR_BUFFER_TOO_SMALL) => {\n                    if !libnawah::channel_discard(c.boot) {\n                        return EXIT_BOOT_READ;\n                    }\n                    libnawah::trace(b\"display|boot|discard=too_long\");\n                }\n                Err(ERR_SHOULD_WAIT) => {}\n",
     "                Err(ERR_BUFFER_TOO_SMALL) | Err(ERR_SHOULD_WAIT) => {}\n",
     ["TST-M6-DISPLAYD-BOOT-LOOP"], "a boot message longer than 64 bytes stays at the head of the queue and the loop spins on it: case=too_long_msg reads pong=0|holds=error:K_E_SVC_TIMEOUT|exit=0x20000|ok=0, the trace display|boot|discard=too_long is missing, failed=too_long_msg,"),
    ("M161", "user/apps/displayd/src/main.rs",
     "        Err(STOPPED) => {\n            libnawah::trace(b\"display|boot|stop=before_ready\");\n            return None;\n        }\n",
     "",
     ["TST-M6-DISPLAYD-BOOT-LOOP"], "a STOP before the LIST answer is read as a failed LIST: case=stop_first reads ready=1|exit=0x20000|ok=0, display|hold|source=list_failure|reason=error|locked=1 appears (forbidden), display|boot|stop=before_ready is missing, failed=stop_first,"),
    # ---- M6 (WP-78): config's WRITE scope at the authority layer (files.md v1.4, RSK-019); all
    # SECURITY (each reopens a write under /SYSTEM outside config's stores); killer
    # TST-M6-CONFIG-WRITE-SCOPE (the fileauth probe with config's mask READ|WRITE|TRANSFER).
    ("M162", "kernel/src/syscall/mod.rs",
     "    if write && !vfs::is_config_store(path) {",
     "    if false && write && !vfs::is_config_store(path) {",
     ["TST-M6-CONFIG-WRITE-SCOPE"], "SECURITY: WRITE alone decides again: step 40 opens /SYSTEM/SERVICES.TXT for writing, probe=0x28, then |ktest|fail| (forbidden)"),
    ("M163", "kernel/src/fs/vfs.rs",
     "        Ok(n) => n.starts_with(b\"CFG\") && matches!(&n[8..], b\"A  \" | b\"B  \"),",
     "        Ok(n) => matches!(&n[8..], b\"A  \" | b\"B  \"),",
     ["TST-M6-CONFIG-WRITE-SCOPE"], "SECURITY: any .A or .B in /SYSTEM is writable: step 46 creates /SYSTEM/AUTHD.A, probe=0x2e, created=1, then |ktest|fail| (forbidden)"),
    ("M164", "kernel/src/fs/vfs.rs",
     "        Ok(n) => n.starts_with(b\"CFG\") && matches!(&n[8..], b\"A  \" | b\"B  \"),",
     "        Ok(n) => n.starts_with(b\"CFG\"),",
     ["TST-M6-CONFIG-WRITE-SCOPE"], "SECURITY: any CFG* name in /SYSTEM is writable: step 47 creates /SYSTEM/CFGPRB.C, probe=0x2f, created=1, then |ktest|fail| (forbidden)"),
    # ---- M6 (WP-49): libui pointer hit-testing and the context menu (ui.md v1.6 §3.6); killer
    # TST-M6-UI-UNIT (user/libui/tests/pointer_menu.rs). SECURITY set: M168 (a disabled item is
    # how an application withholds an action, so choosing it must be impossible).
    ("M165", "user/libui/src/lib.rs",
     "    x >= r.x && x < r.x + r.w && y >= r.y && y < r.y + r.h",
     "    x >= r.x && x <= r.x + r.w && y >= r.y && y < r.y + r.h",
     ["TST-M6-UI-UNIT"], "the hit-test takes the column after an element's right edge as inside it: pointer_focuses_and_activates_the_element_under_it fails (a press at r.x + r.w focuses and activates the button), test result FAILED. 7 passed; 1 failed"),
    ("M166", "user/libui/src/lib.rs",
     "            .filter(|&i| self.elements[i].role.focusable())",
     "            .filter(|_| true)",
     ["TST-M6-UI-UNIT"], "a left press focuses a label: pointer_focuses_and_activates_the_element_under_it fails (Focus to the label instead of None), test result FAILED. 7 passed; 1 failed"),
    ("M167", "user/libui/src/lib.rs",
     "        self.focus = Some(owner);",
     "        let _ = owner;",
     ["TST-M6-UI-UNIT"], "Esc (and an outside press or a choice) closes the menu without returning the focus to its opener: focused() stays None; esc_and_outside_click_close_and_return_focus, context_menu_opens_by_three_ways and menu_wraps_skips_separators_and_disabled_never_chooses fail, test result FAILED. 5 passed; 3 failed"),
    ("M168", "user/libui/src/lib.rs",
     "        if it.separator || !it.enabled {",
     "        if it.separator {",
     ["TST-M6-UI-UNIT"], "SECURITY: Enter on a disabled menu item emits Choose: menu_wraps_skips_separators_and_disabled_never_chooses fails (Some(Choose(3, 3)) instead of None), test result FAILED. 7 passed; 1 failed"),
    ("M169", "user/libui/src/lib.rs",
     "            let opened = m.ax - w;",
     "            let opened = m.ax;",
     ["TST-M6-UI-UNIT"], "in RTL the menu is anchored by its left edge and opens rightwards: menu_mirrors_in_rtl fails (the right edge is not the element's start edge), test result FAILED. 7 passed; 1 failed"),
    # ---- M6 (WP-80): the confirm dialog (ui.md v1.7 §3.7); killer TST-M6-UI-CONFIRM
    # (user/libui/tests/confirm.rs). SECURITY: M171 (a cancel becomes consent).
    ("M171", "user/libui/src/lib.rs",
     "            KEY_ESC => self.give(Answer::Cancel, Event::Cancel),",
     "            KEY_ESC => self.give(Answer::Yes, Event::Cancel),",
     ["TST-M6-UI-CONFIRM"], "SECURITY: Esc answers Yes, so a cancel becomes consent: confirm_default_esc_enter (answer() Some(Yes) instead of Some(Cancel)) and confirm_narrator_lines (\"answer yes\" instead of \"answer cancel\") fail, test result: FAILED. 3 passed; 2 failed"),
    # ---- M6 (WP-50, 50a): the list view (ui.md v1.8 §3.8); killer TST-M6-LISTVIEW-UNIT
    # (user/libui/tests/listview.rs). SECURITY: M176 (a range selects rows the user did not see
    # chosen), M177 (typing opens a row), M179 (a denied folder reported empty), M180 (a name
    # reorders its own extension).
    ("M176", "user/libui/src/list.rs",
     "                self.set_sel(src.order(p), true);",
     "                self.set_sel(p, true);",
     ["TST-M6-LISTVIEW-UNIT"], "SECURITY: a Shift range selects display positions taken as row ids, so in any order but the identity an action on the selection reaches rows the user did not select: single_and_multi_selection ([1, 2] instead of [17, 18] in the reversed order) and sort_stable_and_selection_follows_identity fail, test result: FAILED. 9 passed; 2 failed"),
    ("M177", "user/libui/src/list.rs",
     "                return self.move_to(src, pos, 0);",
     "                return ListEvent::Activate(src.order(pos));",
     ["TST-M6-LISTVIEW-UNIT"], "SECURITY: a type-ahead match activates the row, so typing opens a file: typeahead_latin_and_arabic (Activate(1) instead of Focus(1)) and focus_stays_visible fail, test result: FAILED. 9 passed; 2 failed"),
    ("M178", "user/libui/src/list.rs",
     "            KEY_END => Some(last),",
     "            KEY_END => Some(self.n),",
     ["TST-M6-LISTVIEW-UNIT"], "End goes one past the last row and the view asks the application for position n: visible_rows_bounded_0_1_10000, home_end_pgup_pgdn_exact, single_and_multi_selection, row_narrator_lines_en_ar and focus_stays_visible fail (the RowSource panics on position n), test result: FAILED. 6 passed; 5 failed"),
    ("M179", "user/libui/src/list.rs",
     "        if let Some(r) = self.denied {",
     "        if let Some(r) = self.denied.filter(|_| false) {",
     ["TST-M6-LISTVIEW-UNIT"], "SECURITY (false report): a denied list is described state=empty, so a folder the user may not read is announced as having nothing in it: empty_and_denied_states_text fails, test result: FAILED. 10 passed; 1 failed"),
    ("M180", "user/libui/src/list.rs",
     "        out[n] = if is_bidi_control(c) || is_control(c) {",
     "        out[n] = if is_control(c) {",
     ["TST-M6-LISTVIEW-UNIT"], "SECURITY: a bidi override in a cell is drawn and obeyed, so photo<U+202E>gpj.exe shows as an image name: bidi_controls_in_cells_shown_not_obeyed fails (out[5] is 0x202E, not U+FFFD), test result: FAILED. 10 passed; 1 failed"),
    ("M181", "user/libui/src/list.rs",
     "        let total = self.n;",
     "        let total = self.visible().1;",
     ["TST-M6-LISTVIEW-UNIT"], "row k/n counts the visible rows, not all of them: row_narrator_lines_en_ar fails (row 500/10 instead of row 500/500), test result: FAILED. 10 passed; 1 failed"),
    # ---- M6 (WP-94): a described value cannot forge its line (ui.md v1.9 §3.9, RSK-022).
    ("M193", "user/libui/src/lib.rs",
     "        let named = c == '\"' || list::is_control(cp) || list::is_bidi_control(cp);",
     "        let named = false;",
     ["TST-M5-UI-UNIT"], "SECURITY: a value is written between the quotes as it is: a quote forges an attribute and a newline a second narrator line; a_quote_in_a_typed_value_cannot_forge_an_attribute, a_set_value_with_a_newline_stays_one_line, separators_and_bidi_controls_in_a_value_are_named_not_obeyed and a_long_escaped_value_is_cut_at_a_whole_character_and_still_closed fail, test result: FAILED. 15 passed; 4 failed"),
    # ---- M6 (WP-82): the interactive LOAD budget (boot.md v1.1, «مهلة LOAD»); killer TST-M0-003's
    # source guard (tests/test_ci_workflows.py LoadBudget). M174 (the received-transcript check in
    # tools/project.py) is not registrable: the harness restores only kernel/ and user/ and drives
    # its killers through tools/project.py itself; TST-M5-LAB-TOOL's cases are that check's guard.
    ("M175", "kernel/src/kmain.rs",
     "pub const LOAD_BUDGET_TICKS: u64 = 10_000;",
     "pub const LOAD_BUDGET_TICKS: u64 = 2_000;",
     ["TST-M0-003"], "the LOAD budget back to 2000 ticks (under the 1096 measured on CI run 42696067096): test_the_interactive_load_wait_uses_the_named_budget fails (kernel/src/kmain.rs: LOAD_BUDGET_TICKS = 2_000, not 10000), TST-M0-003 FAILED"),
    # ---- M6 (WP-84): the interactive halt (boot.md v1.2); killer TST-M6-BOOT-HALT (NAWAH.EFI).
    # SECURITY: M172 (a failed manager boots on silently: no halt line, no band, no stop), M173
    # (a manager that never answered is reported as one that answered an error: the halt code
    # blames the manifest for a hang).
    ("M172", "kernel/src/kmain.rs",
     "        if !load.ok {",
     "        if load.ok && !load.ok {",
     ["TST-M6-BOOT-HALT"], "SECURITY: the interactive boot goes on after a failed manager: no halt line and no band, the kernel waits for ever; TST-M6-BOOT-HALT FAIL: phase 1 times out without OSX|<id>|kernel|halt|reason=svcmgr|code=4|wait_ticks= (timeout (hang))"),
    ("M173", "kernel/src/services.rs",
     '        (true, "K_E_SVC_TIMEOUT") => 2,',
     '        (true, "K_E_SVC_TIMEOUT") => 4,',
     ["TST-M6-BOOT-HALT"], "SECURITY: a manager that never answered is halted with code 4 (an answered error) instead of 2: TST-M6-BOOT-HALT FAIL: phase 2 misses OSX|<id>|kernel|halt|reason=svcmgr|code=2|wait_ticks= and its screendump's digit cell is 000080, not 008000"),
    # ---- M6 (WP-99, RSK-024): a wait's deadline is kept whatever spins beside it (boot.md v1.3,
    # ADR-0010's 2026-11-14 amendment). M194 (SECURITY): the waiter stays at the lowest priority
    # after its deadline, so a manager that spins keeps the boot from its LOAD deadline and no
    # halt line appears. M195: a wait with a deadline competes at the best priority from its
    # start, so it starves what it waits for (ADR-0010's demotion is gone for it; join and
    # wait_process, which have no deadline, are untouched, so the boot still reaches the case).
    # M196: the boost outlives the wait (the waiter stays marked waiting with a deadline that
    # has passed). M197: an expired wait competes at the thread's own priority, not the best,
    # so a spinner of better priority still starves it.
    ("M194", "kernel/src/sched/mod.rs",
     "    } else if now >= t.wait_deadline {",
     "    } else if now >= t.wait_deadline && now < t.wait_deadline {",
     ["TST-M6-WAIT-DEADLINE", "TST-M6-BOOT-HALT"], "SECURITY: an expired wait keeps the lowest priority: TST-M6-WAIT-DEADLINE FAIL (exit 37: spinner_prio=0|ok=0 with late about 350 of a limit of 20) and TST-M6-BOOT-HALT FAIL: phase 3 (a spinning manager) times out with no svcmgr line and no halt line"),
    ("M195", "kernel/src/sched/mod.rs",
     "    } else if now >= t.wait_deadline {",
     "    } else if now >= t.wait_deadline || t.wait_deadline != u64::MAX {",
     ["TST-M6-WAIT-DEADLINE"], "a wait with a deadline competes at the best priority before it: beside the priority-1 spinner the waiter is run before its deadline (more than the three polls allowed, or the spinner never runs), spinner_prio=1|ok=0, exit 37, TST-M6-WAIT-DEADLINE FAIL"),
    ("M196", "kernel/src/sched/mod.rs",
     "    set_waiting(false, u64::MAX);\n    held",
     "    held",
     ["TST-M6-WAIT-DEADLINE"], "the boost is never taken back after poll_until: beside the priority-0 spinner the case's thread keeps running after its wait (resumed before the spinner gave up, under spin_ticks=400), spinner_prio=0|ok=0, exit 37, TST-M6-WAIT-DEADLINE FAIL"),
    ("M197", "kernel/src/sched/mod.rs",
     "    } else if now >= t.wait_deadline {\n        0\n",
     "    } else if now >= t.wait_deadline {\n        t.priority\n",
     ["TST-M6-WAIT-DEADLINE"], "an expired wait competes at the thread's own priority: beside the priority-0 spinner the waiter comes back only when the spinner gives up (late past the limit of 20), spinner_prio=0|ok=0, exit 37, TST-M6-WAIT-DEADLINE FAIL"),
    # ---- M6 (WP-100): the application registry's entry parser (apps.md v1 §3, ADR-0023 item 6).
    # M198 (SECURITY): the reserved-id check removed, so an entry may take the id `session`,
    # `desktop`, `narrator` or a service's name and be shown and spoken as one.
    ("M198", "user/nawah-apps/src/lib.rs",
     "    if RESERVED.contains(&id) {",
     "    if RESERVED.contains(&id) && false {",
     ["TST-M6-APP-REGISTRY-FUZZ"], "SECURITY: a reserved id is accepted as an application id: every_service_of_the_system_manifest_is_a_reserved_id, malformed_entries_are_refused_by_name, seeded_generated_malformed_entries_are_refused_by_name, the_contracts_lists_equal_the_crates_and_the_models and the_registry_refuses_duplicates_overflow_and_wrong_file_names fail, test result: FAILED. 4 passed; 5 failed"),
    # ---- M6 (WP-97): a window title in the compositor's own narrator lines (display.md v1.14).
    # M199 (SECURITY): the naming removed, so a title's quote closes it and adds attributes to
    # the compositor's line, and its controls and bidi controls pass as they are.
    ("M199", "user/apps/displayd/src/main.rs",
     "            let named = cp == 0x22 || is_control(cp) || is_bidi_control(cp);",
     "            let named = false && (cp == 0x22 || is_control(cp) || is_bidi_control(cp));",
     ["TST-M5-WINDOW-TITLE"], "SECURITY: a window title is written between the quotes as it is: the narrator reads `window \"x\" focused role=\"button\" focused` (a forbidden marker) and the transcript differs from platform/pc-qemu/expect/window-title.txt at its first line, TST-M5-WINDOW-TITLE FAIL"),
    # M200 (SECURITY): the resize line (say_size) writes the title as it is, while the focus
    # line still names it.
    ("M200", "user/apps/displayd/src/main.rs",
     "            let cut = put_title(&mut o, shown).saturating_add(w.title_cut);",
     "            let cut = {\n                o.put(shown);\n                w.title_cut\n            };",
     ["TST-M5-WINDOW-TITLE-RESIZE"], "SECURITY: the resize line writes the title between the quotes as it is: the narrator reads `window \"x\" resized 9x9 role=\"button\" resized 48x32` (a forbidden marker), the required named resize line is missing and the transcript differs at its second line, TST-M5-WINDOW-TITLE-RESIZE FAIL"),
    # M201, M202 (SECURITY, WP-104, ADR-0013 decision 9): the disk after a timed-out request.
    # M201: the timeout branch no longer stops the device, so the next requests are submitted on
    # the shared header, status byte, buffer and descriptors while the old one may still complete.
    ("M201", "kernel/src/drivers/virtio_blk.rs",
     "            if spins > limit {\n                DISK_STOPPED.store(true, Ordering::SeqCst);\n                self.stopped = true;\n                return Err(BlkError::Timeout);",
     "            if spins > limit {\n                DISK_STOPPED.store(true, Ordering::SeqCst);\n                return Err(BlkError::Timeout);",
     ["TST-M3-BLK-TIMEOUT"], "SECURITY: after a timed-out request the disk serves the next read, write and flush: the line carries after_read=ok, after_write=ok and after_flush=ok (forbidden markers), TST-M3-BLK-TIMEOUT FAIL"),
    # M202: a stopped device refuses a write only after copying its bytes into the shared buffer
    # (the buffer a pending request's device side may still read or write).
    ("M202", "kernel/src/drivers/virtio_blk.rs",
     "        self.refuse_stopped()?;\n        self.check_range(sector, buf.len())?;\n        dma::bytes_mut(self.data, buf.len()).copy_from_slice(buf);\n        self.request(T_OUT, sector, buf.len(), false)",
     "        self.check_range(sector, buf.len())?;\n        dma::bytes_mut(self.data, buf.len()).copy_from_slice(buf);\n        self.refuse_stopped()?;\n        self.request(T_OUT, sector, buf.len(), false)",
     ["TST-M3-BLK-TIMEOUT"], "SECURITY: a refused write has already changed the shared buffer: the line reads buffer_kept=0 (a forbidden marker), TST-M3-BLK-TIMEOUT FAIL"),
    # M203: a read whose request failed hands the shared buffer (an earlier request's bytes) to
    # its caller before it answers the error.
    ("M203", "kernel/src/drivers/virtio_blk.rs",
     "        self.request(T_IN, sector, buf.len(), true)?;\n        buf.copy_from_slice(dma::bytes_mut(self.data, buf.len()));\n        Ok(())",
     "        let r = self.request(T_IN, sector, buf.len(), true);\n        buf.copy_from_slice(dma::bytes_mut(self.data, buf.len()));\n        r",
     ["TST-M3-BLK-TIMEOUT"], "SECURITY: the read that timed out copies the shared buffer over its caller's guard bytes: the line carries caller_kept=0 (a forbidden marker), TST-M3-BLK-TIMEOUT FAIL"),
    # M204: a stopped device publishes a flush to the device and refuses it only afterwards.
    ("M204", "kernel/src/drivers/virtio_blk.rs",
     "        self.refuse_stopped()?;\n        if !self.info.flush {\n            return Ok(());\n        }\n        self.request(T_FLUSH, 0, 0, false)",
     "        if !self.info.flush {\n            return Ok(());\n        }\n        let r = self.request(T_FLUSH, 0, 0, false);\n        self.refuse_stopped()?;\n        r",
     ["TST-M3-BLK-TIMEOUT"], "SECURITY: a refused flush has been published to the device: the answer is still K_E_BLK_NEEDS_RESET but the line no longer carries published=0 (the required line is missing), TST-M3-BLK-TIMEOUT FAIL"),
    # M205-M207 (SECURITY, WP-105, files.md v1.5, ADR-0014 item 6): delete and truncate keep the
    # directory entry ahead of the frees. M205: delete frees the chain before it writes the entry.
    ("M205", "kernel/src/fs/fat32.rs",
     "        let mut dead = e;\n        dead.name[0] = 0xE5;\n        self.store_entry(&dead)?;\n        let freed = if e.first >= 2 {\n            self.free_chain(e.first)?\n        } else {\n            0\n        };\n        Ok(freed)",
     "        let freed = if e.first >= 2 {\n            self.free_chain(e.first)?\n        } else {\n            0\n        };\n        let mut dead = e;\n        dead.name[0] = 0xE5;\n        self.store_entry(&dead)?;\n        Ok(freed)",
     ["TST-M3-FAT32-FAULT-UNLINK"], "SECURITY: a delete that fails after a cluster is freed in the FAT copy the kernel reads leaves the name with a chain that runs into free clusters: the sweep's line carries a bad count that is not 0, TST-M3-FAT32-FAULT-UNLINK FAIL"),
    # M206: truncate frees the chain before the emptied entry is stored.
    ("M206", "kernel/src/fs/fat32.rs",
     "        self.store_entry(&emptied)?;\n        *file = emptied;\n        if old_first >= 2 {\n            self.free_chain(old_first)\n        } else {\n            Ok(0)\n        }",
     "        let freed = if old_first >= 2 {\n            self.free_chain(old_first)?\n        } else {\n            0\n        };\n        self.store_entry(&emptied)?;\n        *file = emptied;\n        Ok(freed)",
     ["TST-M3-FAT32-FAULT-TRUNCATE"], "SECURITY: a truncation that fails after a cluster is freed in the FAT copy the kernel reads leaves the stored entry pointing at freed clusters: the sweep's line carries a bad count that is not 0, TST-M3-FAT32-FAULT-TRUNCATE FAIL"),
    # M207: truncate empties the shared node before the emptied entry is stored.
    ("M207", "kernel/src/fs/fat32.rs",
     "        self.store_entry(&emptied)?;\n        *file = emptied;\n",
     "        *file = emptied;\n        self.store_entry(&emptied)?;\n",
     ["TST-M3-FAT32-FAULT-TRUNCATE"], "SECURITY: a truncation whose entry write is refused leaves the node of every open empty over a file the disk still holds whole: the sweep's line carries node_differs that is not 0, TST-M3-FAT32-FAULT-TRUNCATE FAIL"),
    # ---- M6 tooling mutants (WP-90 harness item: reset() restores tools/, tests/ and .github/;
    # host killers only, no image). M174 (WP-82): the received-transcript check of forbidden
    # markers removed. M185-M190 (WP-83, 83a): adopt-native and the verify workflow's merge job.
    # All SECURITY: each reopens a path for a forged, foreign or partial verdict to become evidence.
    ("M174", "tools/project.py",
     '    present_forbidden += [f"{m} ({name})" for name, r in received for m in forbidden if m in r]',
     "    present_forbidden += []",
     ["TST-M5-LAB-TOOL"], "SECURITY: a forbidden marker the guest wrote only to the console transcript no longer fails the case"),
    ("M185", "tools/project.py",
     "            if want != got:\n                print(f\"adopt refused: {d.name} names {got!r} where {name} is {want!r}\")",
     "            if want != got and name != \"GITHUB_RUN_ATTEMPT\":\n                print(f\"adopt refused: {d.name} names {got!r} where {name} is {want!r}\")",
     ["TST-M0-007"], "SECURITY: adopt-native no longer compares the run attempt, so another attempt's directories are adopted as this run's"),
    ("M186", "tools/project.py",
     "        have = run_ci_identity(d)\n        if have is None:\n            print(f\"adopt refused: {d.name} carries no ci identity",
     "        have = run_ci_identity(d) or tuple(expect)\n        if have is None:\n            print(f\"adopt refused: {d.name} carries no ci identity",
     ["TST-M0-007"], "SECURITY: a new directory without ci identity is adopted as if this run wrote it"),
    ("M187", ".github/workflows/verify.yml",
     "        if: ${{ !cancelled() && steps.adopt.outcome == 'success' && (github.event_name == 'push' || github.event_name == 'workflow_dispatch') }}",
     "        if: always()",
     ["TST-M0-003"], "SECURITY: Publish runs even when the adopt step failed or the run was cancelled"),
    ("M188", ".github/workflows/verify.yml",
     "  contents: read  # the code under test runs here",
     "  contents: write  # the code under test runs here",
     ["TST-M0-003"], "SECURITY: the top-level token may write, so the code under test in job a can push"),
    ("M189", ".github/workflows/verify.yml",
     "    needs: [a, b, shard-1, shard-2, shard-3, shard-4, shard-5, shard-6, shard-7, shard-8, shard-9, shard-10, shard-11, shard-12, g]\n    if: ${{ !cancelled() }}",
     "    needs: [a, b, shard-1, shard-2, shard-3, shard-4, shard-5, shard-6, shard-7, shard-8, shard-9, shard-10, shard-11, shard-12, g]\n    if: always()",
     ["TST-M0-003"], "SECURITY: the merge job runs on a cancelled run (always() instead of !cancelled())"),
    ("M190", ".github/workflows/verify.yml",
     'echo "::error title=Merge::evidence-$slot is missing or holds no run directory"; exit 1',
     'echo "::error title=Merge::evidence-$slot is missing or holds no run directory"; continue',
     ["TST-M0-003"], "SECURITY: the missing-slot tolerance restored: a missing or empty slot is skipped and the rest adopted"),
    # M220..M224 (SECURITY, WP-117, files.md v1.9, ADR-0014 item 10): the file system stops with
    # the disk. M220: fs::with no longer asks whether the disk has stopped.
    ("M220", "kernel/src/fs/mod.rs",
     "    let g = VOLUME.lock();\n    if stopped() {\n        return Err(stop_error());\n    }\n",
     "    let g = VOLUME.lock();\n",
     ["TST-M3-FAT32-STOP"], "SECURITY: after the disk has stopped a read at the end of an open file, a write of no bytes and a stat of the root answer success from memory, to a process too: the kernel's own calls carry end_read=ok, empty_write=ok, root_stat=ok and stale_write=K_E_FS_RANGE (the process is still answered ERR_IO by the system-call layer), TST-M3-FAT32-STOP FAIL"),
    # M221: vfs::seek no longer asks.
    ("M221", "kernel/src/fs/vfs.rs",
     "    if super::stopped() {\n        return Err(super::stop_error());\n    }\n    if pos > u64::from(f.node.lock().size) {",
     "    if pos > u64::from(f.node.lock().size) {",
     ["TST-M3-FAT32-STOP"], "SECURITY: after the disk has stopped a seek answers success from memory and moves the position: the kernel's own seek carries seek=ok and pos_moved=1 (the process is still answered ERR_IO by the system-call layer), TST-M3-FAT32-STOP FAIL"),
    # M222: vfs::write refuses a position past the size from the node, before the disk is asked.
    ("M222", "kernel/src/fs/vfs.rs",
     "        super::with(|fs| fs.write(&mut e, pos as u32, data))?\n",
     "        if pos > u64::from(e.size) {\n            return Err(FsError::Range);\n        }\n        super::with(|fs| fs.write(&mut e, pos as u32, data))?\n",
     ["TST-M3-FAT32-STOP"], "SECURITY: after the disk has stopped a write through an open whose position is past the size answers the range error from memory: the line carries stale_write=K_E_FS_RANGE, TST-M3-FAT32-STOP FAIL"),
    # M223: vfs::seek asks only after it has moved the position.
    ("M223", "kernel/src/fs/vfs.rs",
     "    if super::stopped() {\n        return Err(super::stop_error());\n    }\n    if pos > u64::from(f.node.lock().size) {\n        return Err(FsError::Range);\n    }\n    f.pos = pos;\n    Ok(pos)",
     "    if pos > u64::from(f.node.lock().size) {\n        return Err(FsError::Range);\n    }\n    f.pos = pos;\n    if super::stopped() {\n        return Err(super::stop_error());\n    }\n    Ok(pos)",
     ["TST-M3-FAT32-STOP"], "SECURITY: a seek refused after the disk has stopped has already moved the open's position: the line carries pos_moved=1, TST-M3-FAT32-STOP FAIL"),
    # M224: the driver stops the device and does not set the flag the file system reads.
    ("M224", "kernel/src/drivers/virtio_blk.rs",
     "                DISK_STOPPED.store(true, Ordering::SeqCst);\n                self.stopped = true;\n",
     "                self.stopped = true;\n",
     ["TST-M3-FAT32-STOP"], "SECURITY: the disk stops and the file system never learns it: the calls that ask nothing of the disk answer from memory and no line kernel|fs|stopped is written, TST-M3-FAT32-STOP FAIL"),
    # M226..M238 (SECURITY, WP-126): the host image check names a damaged entry and a reserved
    # value in any FAT copy. M226: an entry's first cluster is no longer looked at.
    ("M226", "tools/fat32.py",
     "                if not 2 <= entry_first < img.clusters + 2 and (entry_first != 0 or e[11] & ATTR_DIR):\n",
     "                if False:\n",
     ["TST-M3-FAT32-TOOL"], "SECURITY: `check` walks a directory or a file whose first cluster is no cluster of the volume as an empty one and names nothing: the host cases on the damaged directory and the damaged file fail, TST-M3-FAT32-TOOL FAIL"),
    # M227: a first cluster of 0 is accepted for a directory as it is for an empty file.
    ("M227", "tools/fat32.py",
     "                if not 2 <= entry_first < img.clusters + 2 and (entry_first != 0 or e[11] & ATTR_DIR):\n",
     "                if not 2 <= entry_first < img.clusters + 2 and entry_first != 0:\n",
     ["TST-M3-FAT32-TOOL"], "SECURITY: a directory entry whose first cluster is 0 is walked as an empty directory: the host case on the directory with a first cluster of 0 fails, TST-M3-FAT32-TOOL FAIL"),
    # M231: the empty file is no longer excepted.
    ("M231", "tools/fat32.py",
     "                if not 2 <= entry_first < img.clusters + 2 and (entry_first != 0 or e[11] & ATTR_DIR):\n",
     "                if not 2 <= entry_first < img.clusters + 2:\n",
     ["TST-M3-FAT32-TOOL"], "SECURITY: every empty file is called damaged, so every image a guest case leaves with one fails for no fault: the host case on the healthy empty file fails, TST-M3-FAT32-TOOL FAIL"),
    # M232: a first cluster past the volume, or an end mark, is accepted.
    ("M232", "tools/fat32.py",
     "                if not 2 <= entry_first < img.clusters + 2 and (entry_first != 0 or e[11] & ATTR_DIR):\n",
     "                if not 2 <= entry_first and (entry_first != 0 or e[11] & ATTR_DIR):\n",
     ["TST-M3-FAT32-TOOL"], "SECURITY: a directory or an empty file whose first cluster is an end mark is walked as empty and named nowhere: the host cases with a first cluster of 0x0FFFFFF8 fail, TST-M3-FAT32-TOOL FAIL"),
    # M236: only attributes that are exactly a directory's make an entry a directory.
    ("M236", "tools/fat32.py",
     "                if not 2 <= entry_first < img.clusters + 2 and (entry_first != 0 or e[11] & ATTR_DIR):\n",
     "                if not 2 <= entry_first < img.clusters + 2 and (entry_first != 0 or e[11] == ATTR_DIR):\n",
     ["TST-M3-FAT32-TOOL"], "SECURITY: a directory whose attributes carry another bit besides the directory's (the kernel asks that bit alone) passes with a first cluster of 0: the host case with attributes 0x30 fails, TST-M3-FAT32-TOOL FAIL"),
    # M238: the first number past the volume is followed as a cluster.
    ("M238", "tools/fat32.py",
     "            if c >= img.clusters + 2 or c in seen:\n",
     "            if c > img.clusters + 2 or c in seen:\n",
     ["TST-M3-FAT32-TOOL"], "SECURITY: a link to the first number that is no cluster of the volume is followed and the file is not named: the host case with that number in a chain fails, TST-M3-FAT32-TOOL FAIL"),
    # M228: a chain that reaches the reserved value 1 ends quietly.
    ("M228", "tools/fat32.py",
     "        if c == 1 and got:\n",
     "        if False:\n",
     ["TST-M3-FAT32-TOOL"], "SECURITY: the reserved value 1 in a chain of either FAT copy is taken for the chain's end: the host cases on the second copy and on the first fail, TST-M3-FAT32-TOOL FAIL"),
    # M229: the scan for reserved and out-of-range values reads the first copy only.
    ("M229", "tools/fat32.py",
     "    for fat in range(1, img.nfats):\n        for c in range(2, img.clusters + 2):\n",
     "    for fat in range(1, 1):\n        for c in range(2, img.clusters + 2):\n",
     ["TST-M3-FAT32-TOOL"], "SECURITY: a reserved or out-of-range value outside every chain in the second FAT copy is no problem: the host case fails, TST-M3-FAT32-TOOL FAIL"),
    # M234: the second copy is scanned only with --faulted.
    ("M234", "tools/fat32.py",
     "    for fat in range(1, img.nfats):\n        for c in range(2, img.clusters + 2):\n",
     "    for fat in range(1, img.nfats if faulted else 1):\n        for c in range(2, img.clusters + 2):\n",
     ["TST-M3-FAT32-TOOL"], "SECURITY: without --faulted an invalid value in the second copy is reported only as copies that differ, not by its entry: the host case's plain-mode half fails, TST-M3-FAT32-TOOL FAIL"),
    # M235: the first number past the volume passes the second copy's scan.
    ("M235", "tools/fat32.py",
     "            if v == 1 or (2 <= v < 0x0FFFFFF7 and v >= img.clusters + 2):\n                problems.append(f\"FAT{fat}[{c}] = {v:#x} invalid\"); break\n",
     "            if v == 1 or (2 <= v < 0x0FFFFFF7 and v > img.clusters + 2):\n                problems.append(f\"FAT{fat}[{c}] = {v:#x} invalid\"); break\n",
     ["TST-M3-FAT32-TOOL"], "SECURITY: the first number that is no cluster of the volume is accepted in the second FAT copy: the host case fails, TST-M3-FAT32-TOOL FAIL"),
    # M237: the second copy's scan no longer knows the reserved values below the bad-cluster mark.
    ("M237", "tools/fat32.py",
     "            if v == 1 or (2 <= v < 0x0FFFFFF7 and v >= img.clusters + 2):\n                problems.append(f\"FAT{fat}[{c}] = {v:#x} invalid\"); break\n",
     "            if v == 1 or (2 <= v < 0x0FFFFFF1 and v >= img.clusters + 2):\n                problems.append(f\"FAT{fat}[{c}] = {v:#x} invalid\"); break\n",
     ["TST-M3-FAT32-TOOL"], "SECURITY: the reserved values 0x0FFFFFF1 to 0x0FFFFFF6 outside every chain pass the second FAT copy's scan: the host case with 0x0FFFFFF6 fails, TST-M3-FAT32-TOOL FAIL"),
    # M230: the first copy is no longer scanned for reserved and out-of-range values.
    ("M230", "tools/fat32.py",
     "        if v == 1 or (2 <= v < 0x0FFFFFF7 and v >= img.clusters + 2):\n            problems.append(f\"FAT[{c}] = {v:#x} invalid\"); break\n",
     "        if False:\n            problems.append(f\"FAT[{c}] = {v:#x} invalid\"); break\n",
     ["TST-M3-FAT32-TOOL"], "SECURITY: a reserved or out-of-range value outside every chain in the first FAT copy is counted as a lost cluster and can meet a case's exact count (the red team ran it: exit 0 with --expect-lost 2): the host case on the first copy fails, TST-M3-FAT32-TOOL FAIL"),
    # M233: the other FAT copies are walked only with --faulted.
    ("M233", "tools/fat32.py",
     "    for fat in range(1, img.nfats):\n        strict_o, longer_o, owned_o, complete_o, reached_o = tree_findings(img, fat)\n",
     "    for fat in range(1, img.nfats if faulted else 1):\n        strict_o, longer_o, owned_o, complete_o, reached_o = tree_findings(img, fat)\n",
     ["TST-M3-FAT32-TOOL"], "SECURITY: without --faulted a reserved or out-of-range value in a chain of the second copy is not tied to the file or the directory that holds it: the plain-mode halves of the host cases fail, TST-M3-FAT32-TOOL FAIL"),
    # M225: the system-call layer no longer asks first for the calls of the files contract.
    ("M225", "kernel/src/syscall/mod.rs",
     "    if crate::fs::stopped() {\n        ERR_IO\n    } else {\n        f()\n    }\n",
     "    f()\n",
     ["TST-M3-FAT32-STOP"], "SECURITY: after the disk has stopped a file call whose path, flags or handle a working disk would refuse answers that refusal, not ERR_IO: the application exits at its step 13, the line carries app_exit=0xd, TST-M3-FAT32-STOP FAIL"),
    # M219 (SECURITY, WP-120, files.md v1.8, ADR-0014 item 9): the first FAT copy, the one the
    # kernel reads, is written first again.
    ("M219", "kernel/src/fs/fat32.rs",
     "        for k in (0..self.fats).rev() {\n            let sector = u64::from(self.reserved + k * self.fat_sectors) + (off / SECTOR) as u64;",
     "        for k in 0..self.fats {\n            let sector = u64::from(self.reserved + k * self.fat_sectors) + (off / SECTOR) as u64;",
     ["TST-M3-FAT32-FAULT-WRITE", "TST-M3-FAT32-FAULT-UNLINK", "TST-M3-FAT32-FAULT-TRUNCATE", "TST-M3-FAT32-FAULT-CREATE", "TST-M3-FAT32-FAULT-CREATE-COPIES"], "SECURITY: a link written in the first FAT copy and refused in the second stays missing there once the append is made again: the host check finds a chain shorter than its size in the second copy and other numbers of lost clusters and longer chains than the case pins (56 and 3 where 53 and 2 are), TST-M3-FAT32-FAULT-WRITE FAIL; the delete and the truncate cases count 9 lost where 12 are pinned, FAIL; in the create sweep, which reads both copies after every call since WP-138, the second copy is behind the first (the directory's chain shorter along it: second_shorter=2; a cluster marked in the first copy and free in the second: first_marks=7; second_names=1, beside grown=2 and retry_grew=6), TST-M3-FAT32-FAULT-CREATE FAIL (seen locally: TST-M3-FAT32-FAULT-ONE-CREATE fails too, by the same fields); TST-M3-FAT32-FAULT-CREATE-COPIES FAIL (second_shorter=2, first_marks=7, second_links=2, second_names=1, second_longer=0, second_marks=0)"),
    # M252..M254 (SECURITY, WP-124, files.md v1.10, ADR-0014 item 11): a FAT write stops at its
    # first refused write. The older fault cases refuse write N and every write after it, so a
    # refusal that fat_set swallows is followed by another refused, checked write and nothing
    # shows; the two cases under the hook's once mode refuse write N alone.
    # M252: a refused FAT write is ignored.
    ("M252", "kernel/src/fs/fat32.rs",
     "            s[off % SECTOR..off % SECTOR + 4].copy_from_slice(&new.to_le_bytes());\n            block::write(sector, &s)?;\n",
     "            s[off % SECTOR..off % SECTOR + 4].copy_from_slice(&new.to_le_bytes());\n            let _ = block::write(sector, &s);\n",
     ["TST-M3-FAT32-FAULT-ONE-UNLINK", "TST-M3-FAT32-FAULT-ONE-TRUNCATE"], "SECURITY: a delete or a truncation whose FAT write the disk refused goes on and answers success, the two FAT copies no longer agreeing on a cluster the kernel may hand out again: the sweeps' lines carry failed, io and stopped below 9 and once_refused=0, TST-M3-FAT32-FAULT-ONE-UNLINK and TST-M3-FAT32-FAULT-ONE-TRUNCATE FAIL"),
    # M253: only the write of the copy the kernel reads is checked.
    ("M253", "kernel/src/fs/fat32.rs",
     "            s[off % SECTOR..off % SECTOR + 4].copy_from_slice(&new.to_le_bytes());\n            block::write(sector, &s)?;\n",
     "            s[off % SECTOR..off % SECTOR + 4].copy_from_slice(&new.to_le_bytes());\n            let r = block::write(sector, &s);\n            if k == 0 {\n                r?;\n            }\n",
     ["TST-M3-FAT32-FAULT-ONE-UNLINK", "TST-M3-FAT32-FAULT-ONE-TRUNCATE"], "SECURITY: a refused write of the second FAT copy is swallowed and the call goes on: WP-120's defect comes back (the copies part and no error says so): the sweeps' lines carry failed, io and stopped below 9 and once_refused=0, TST-M3-FAT32-FAULT-ONE-UNLINK and TST-M3-FAT32-FAULT-ONE-TRUNCATE FAIL"),
    # M254: the test kernel's once mode refuses every later write too (it is the older mode).
    ("M254", "kernel/src/block/mod.rs",
     "        n >= FAIL_FROM.load(Ordering::SeqCst) && n <= FAIL_TO.load(Ordering::SeqCst)\n",
     "        n >= FAIL_FROM.load(Ordering::SeqCst)\n",
     ["TST-M3-FAT32-FAULT-ONE-UNLINK", "TST-M3-FAT32-FAULT-ONE-TRUNCATE"], "SECURITY: the hook that should refuse one write alone refuses all after it, so the two cases would judge what the older cases judge and let M252 and M253 live: the sweeps' lines carry once_next_ok=0, TST-M3-FAT32-FAULT-ONE-UNLINK and TST-M3-FAT32-FAULT-ONE-TRUNCATE FAIL"),
    # M255..M257 (SECURITY, WP-124, from its red team): the whole call stops at the refused
    # write, not fat_set alone. M255: after the main FSInfo write is refused the backup is
    # written and the first error returned at the end; only the count of the writes shows it.
    ("M255", "kernel/src/fs/fat32.rs",
     "            s[492..496].copy_from_slice(&hint.to_le_bytes());\n            block::write(sector, &s)?;\n",
     "            s[492..496].copy_from_slice(&hint.to_le_bytes());\n            let r = block::write(sector, &s);\n            if r.is_err() {\n                if sector == u64::from(self.fsinfo) && self.bk_boot != 0 {\n                    let _ = block::write(u64::from(self.bk_boot) + 1, &s);\n                }\n                r?;\n            }\n",
     ["TST-M3-FAT32-FAULT-ONE-UNLINK", "TST-M3-FAT32-FAULT-ONE-TRUNCATE"], "SECURITY: a call whose write the disk refused goes on writing and reports the error at its end: the answer and the image are the ones of a call that stopped, and only the count of its disk writes differs: the sweeps' lines carry stopped=8 beside failed=9 and io=9, TST-M3-FAT32-FAULT-ONE-UNLINK and TST-M3-FAT32-FAULT-ONE-TRUNCATE FAIL"),
    # M256: the refusal of the main FSInfo write is swallowed.
    ("M256", "kernel/src/fs/fat32.rs",
     "            s[492..496].copy_from_slice(&hint.to_le_bytes());\n            block::write(sector, &s)?;\n",
     "            s[492..496].copy_from_slice(&hint.to_le_bytes());\n            let r = block::write(sector, &s);\n            if sector != u64::from(self.fsinfo) {\n                r?;\n            }\n",
     ["TST-M3-FAT32-FAULT-ONE-UNLINK", "TST-M3-FAT32-FAULT-ONE-TRUNCATE"], "SECURITY: a delete or a truncation whose main FSInfo write the disk refused answers success (files.md v1.10 says it answers an I/O error until WP-123 decides otherwise with a case): the sweeps' lines carry failed=8, io=8 and stopped=8, TST-M3-FAT32-FAULT-ONE-UNLINK and TST-M3-FAT32-FAULT-ONE-TRUNCATE FAIL"),
    # M257: a refused FAT write is tried once more.
    ("M257", "kernel/src/fs/fat32.rs",
     "            s[off % SECTOR..off % SECTOR + 4].copy_from_slice(&new.to_le_bytes());\n            block::write(sector, &s)?;\n",
     "            s[off % SECTOR..off % SECTOR + 4].copy_from_slice(&new.to_le_bytes());\n            if block::write(sector, &s).is_err() {\n                block::write(sector, &s)?;\n            }\n",
     ["TST-M3-FAT32-FAULT-ONE-UNLINK", "TST-M3-FAT32-FAULT-ONE-TRUNCATE"], "SECURITY: a FAT write the disk refused is sent again and the call answers success, so the caller never learns the disk refused a write (files.md v1.10: the call stops and answers an I/O error): the sweeps' lines carry failed=3, io=3, stopped=3 and once_refused=0, TST-M3-FAT32-FAULT-ONE-UNLINK and TST-M3-FAT32-FAULT-ONE-TRUNCATE FAIL"),
    # M258..M260 (SECURITY, WP-131, files.md v1.11, ADR-0014 item 12): a write stops at its
    # first refused disk write. The older write case refuses write N and every write after it,
    # so a swallowed refusal is followed by another refused, checked write; the case under the
    # hook's once mode refuses write N alone. M258: the refusal of the write that zeroes a new
    # cluster is swallowed.
    ("M258", "kernel/src/fs/fat32.rs",
     "                        block::write(base + u64::from(i), &zero)?;\n",
     "                        let _ = block::write(base + u64::from(i), &zero);\n",
     ["TST-M3-FAT32-FAULT-ONE-WRITE", "TST-M3-FAT32-FAULT-CREATE", "TST-M3-FAT32-FAULT-ONE-CREATE"], "SECURITY: a write whose new cluster the disk refused to zero goes on and answers success; the case sees that answer (on the lab's volume a cluster is one sector and the data write that follows covers it, so no unzeroed byte is left to read here; where a cluster is not covered, as in a directory that grows, it is read: the create case under one refused write): the sweeps' lines carry failed=20, bad=3 and ghost=3 for a new file and failed=8 for an append, TST-M3-FAT32-FAULT-ONE-WRITE FAIL; and a create that grows its directory under a disk that refuses write N and all after asks for one write more at the zeroing's refusal (stopped=7 beside failed=8), TST-M3-FAT32-FAULT-CREATE FAIL; and with one write refused alone that create answers success with its new cluster linked and never zeroed, and the directory lists the names the cluster held (strays=90, failed=7, absent=7), TST-M3-FAT32-FAULT-ONE-CREATE FAIL"),
    # M259: the refusal of a data write is swallowed.
    ("M259", "kernel/src/fs/fat32.rs",
     "            block::write(sector, &s)?;\n            done += n;\n",
     "            let _ = block::write(sector, &s);\n            done += n;\n",
     ["TST-M3-FAT32-FAULT-ONE-WRITE"], "SECURITY: a write whose data the disk refused answers success and the file reads bytes that were never stored: the sweeps' lines carry failed=20, bad=3 and ghost=3 for a new file and failed=8 for an append, TST-M3-FAT32-FAULT-ONE-WRITE FAIL"),
    # M260: after a refused data write one more disk write is asked for (the entry as it was)
    # before the error is returned.
    ("M260", "kernel/src/fs/fat32.rs",
     "            block::write(sector, &s)?;\n            done += n;\n",
     "            if let Err(e) = block::write(sector, &s) {\n                let _ = self.store_entry(file);\n                return Err(FsError::Io(e));\n            }\n            done += n;\n",
     ["TST-M3-FAT32-FAULT-ONE-WRITE"], "SECURITY: a write whose data write was refused asks for one more disk write (the entry as it was) and then reports the error: the answer and the image are those of a call that stopped, and only the count of its disk writes differs: the sweeps' lines carry stopped=20, 8 and 8 beside failed=23, 9 and 9, TST-M3-FAT32-FAULT-ONE-WRITE FAIL"),
    # M261..M263 (WP-133, files.md v1.12, ADR-0014 item 13): a create that must add a cluster to
    # its directory stops at its first refused disk write and leaves no name. No older sweep
    # runs a create (TST-M3-FAT32-STOP opens with O_CREATE after its disk stopped, once, with no
    # directory growing). M261 (SECURITY): the refusal of the write that links the
    # directory's tail to the new cluster is swallowed.
    ("M261", "kernel/src/fs/fat32.rs",
     "                self.fat_set(tail, n)?;\n",
     "                let _ = self.fat_set(tail, n);\n",
     ["TST-M3-FAT32-FAULT-CREATE", "TST-M3-FAT32-FAULT-ONE-CREATE", "TST-M3-FAT32-FAULT-CREATE-COPIES"], "SECURITY: a create whose link of the directory's tail the disk refused goes on to the entry's write, into a cluster the directory does not reach; under a disk that refuses every later write too the answer and the image are those of a call that stopped and only the count of its disk writes differs: the line carries stopped=6 beside failed=8, TST-M3-FAT32-FAULT-CREATE FAIL; with one write refused alone the create answers success for a name no lookup finds (ghost=2, failed=6; after the refusal of the link's second write the name is listed along the second FAT copy alone: second_names=1), TST-M3-FAT32-FAULT-ONE-CREATE FAIL; TST-M3-FAT32-FAULT-CREATE-COPIES FAIL by second_names=1 alone"),
    # M262 (not SECURITY: no answer and no name along the first FAT copy differs): the new entry
    # is written into the new cluster before the directory's tail is linked to it.
    ("M262", "kernel/src/fs/fat32.rs",
     "                let n = self.alloc_cluster()?;\n                self.fat_set(tail, n)?;\n                EntryLoc {\n                    cluster: n,\n                    index: 0,\n                }\n            }\n        };\n",
     "                let n = self.alloc_cluster()?;\n                let loc = EntryLoc {\n                    cluster: n,\n                    index: 0,\n                };\n                let e = Entry {\n                    name,\n                    attr: ATTR_ARCHIVE,\n                    first: 0,\n                    size: 0,\n                    loc,\n                };\n                self.store_entry(&e)?;\n                self.fat_set(tail, n)?;\n                return Ok(e);\n            }\n        };\n",
     ["TST-M3-FAT32-FAULT-CREATE", "TST-M3-FAT32-FAULT-ONE-CREATE", "TST-M3-FAT32-FAULT-CREATE-COPIES"], "the order of a growth's last writes is reversed: with the last write refused, the reversed order leaves a marked cluster that holds an entry and that the directory does not reach along the first FAT copy (lost once the create made again links another), where the present order leaves an empty cluster at the directory's end; no answer and no name along the first copy differs (the entry's name is then listed along the second FAT copy and not along the first until the next create: second_names=1 in both create cases, which read the second copy since WP-138); the line carries grown=0, retry_grew=8 and second_names=1 (the case's own judgement fails on the last) and the host counts six lost clusters where five are pinned, TST-M3-FAT32-FAULT-CREATE FAIL; TST-M3-FAT32-FAULT-ONE-CREATE FAIL by the same three fields; TST-M3-FAT32-FAULT-CREATE-COPIES, which once its sweep has started judges nothing but the second copy's fields, FAIL by second_names=1 alone"),
    # M263 (SECURITY): the refusal of the new entry's write is swallowed.
    ("M263", "kernel/src/fs/fat32.rs",
     "        self.store_entry(&e)?;\n        Ok(e)\n",
     "        let _ = self.store_entry(&e);\n        Ok(e)\n",
     ["TST-M3-FAT32-FAULT-CREATE", "TST-M3-FAT32-FAULT-ONE-CREATE"], "SECURITY: a create whose entry the disk refused to store answers success, and the caller holds a file the volume does not name: the line carries failed=7 and io=7 (absent stays 8: the name is not on the disk), TST-M3-FAT32-FAULT-CREATE FAIL; under one refused write the same answer, counted as ghost=1, TST-M3-FAT32-FAULT-ONE-CREATE FAIL"),
    # M266 (SECURITY, from WP-134's red team): the hook's once mode refuses one write alone only
    # when that write is the next one; armed for a later write it refuses every write after it
    # too. The mode was shown for its first write only, and the once-mode sweeps read the same
    # numbers under both modes; the create case now makes each create again inside the armed
    # window.
    ("M266", "kernel/src/block/mod.rs",
     "        FAIL_TO.store(at, Ordering::SeqCst);\n",
     "        FAIL_TO.store(if nth == 1 { at } else { u32::MAX }, Ordering::SeqCst);\n",
     ["TST-M3-FAT32-FAULT-ONE-CREATE"], "SECURITY: the hook that should refuse write N alone refuses every write after it for N of two and more, so the once-mode cases would judge what the older cases judge: the create made again inside the armed window is refused and the line carries retry_ok=1, names=46 and dir_clusters=4, TST-M3-FAT32-FAULT-ONE-CREATE FAIL (seen locally: TST-M3-FAT32-FAULT-ONE-UNLINK, TST-M3-FAT32-FAULT-ONE-TRUNCATE and TST-M3-FAT32-FAULT-ONE-WRITE pass under it)"),
    # M267 (SECURITY, from WP-134's red team): the refusal of a new cluster's zeroing is answered
    # only after FSInfo's writes.
    ("M267", "kernel/src/fs/fat32.rs",
     "                    for i in 0..self.sectors_per_cluster {\n                        block::write(base + u64::from(i), &zero)?;\n                    }\n                    self.fsinfo_adjust(-1, k + 1)?;\n",
     "                    let mut r = Ok(());\n                    for i in 0..self.sectors_per_cluster {\n                        r = r.and(block::write(base + u64::from(i), &zero));\n                    }\n                    self.fsinfo_adjust(-1, k + 1)?;\n                    r?;\n",
     ["TST-M3-FAT32-FAULT-ONE-CREATE"], "SECURITY: an allocation whose zeroing the disk refused goes on to FSInfo's writes before it answers the error: the answer and everything the case reads are those of a call that stopped, and only the count of its disk writes differs (stopped=7 beside failed=8), TST-M3-FAT32-FAULT-ONE-CREATE FAIL (seen locally: TST-M3-FAT32-FAULT-CREATE fails too, by the same count)"),
    # M268 (SECURITY, from WP-138's red team; files.md v1.14, ADR-0014 item 15): the second FAT
    # copy's link of the directory's tail is written before the new cluster is zeroed. The create
    # made again writes that link over, so nothing the cases took before WP-138 sees it; the
    # second copy's fields, read before the create is made again, do.
    ("M268", "kernel/src/fs/fat32.rs",
     "                let n = self.alloc_cluster()?;\n                self.fat_set(tail, n)?;\n",
     "                let n = self\n                    .nth_free(1, self.alloc_end())?\n                    .ok_or(FsError::DiskFull)?;\n                self.fat_set(n, EOC)?;\n                let off = tail as usize * 4;\n                let mut s = [0u8; SECTOR];\n                for k in [1, 0] {\n                    let sector =\n                        u64::from(self.reserved + k * self.fat_sectors) + (off / SECTOR) as u64;\n                    block::read(sector, &mut s)?;\n                    s[off % SECTOR..off % SECTOR + 4].copy_from_slice(&n.to_le_bytes());\n                    block::write(sector, &s)?;\n                    if k == 1 {\n                        block::write(self.cluster_sector(n)?, &[0u8; SECTOR])?;\n                        self.fsinfo_adjust(-1, n + 1)?;\n                    }\n                }\n",
     ["TST-M3-FAT32-FAULT-CREATE", "TST-M3-FAT32-FAULT-ONE-CREATE", "TST-M3-FAT32-FAULT-CREATE-COPIES"], "SECURITY: a growth that writes the second FAT copy's link of the directory's tail before it zeroes the new cluster: when the zeroing is refused, the second copy's chain of the directory is left on a cluster that still holds what a deleted file left, and a reader of that copy lists those entries as names; the create made again writes the link over, so the final image does not hold the link, and the host check and every number the create cases took before WP-138 are the present code's (by reading, the image differs only where nothing is pinned: FSInfo's free count, one decrement fewer, and one more lost cluster left unzeroed; seen locally: both cases as they were at fa8132331 pass with it); read before the create is made again, the line carries second_names=1 (the case's own judgement fails) and second_longer=4 where 1 is pinned, TST-M3-FAT32-FAULT-CREATE FAIL; TST-M3-FAT32-FAULT-ONE-CREATE FAIL by the same two fields; TST-M3-FAT32-FAULT-CREATE-COPIES, which once its sweep has started judges nothing but the second copy's fields, FAIL (second_names=1, second_longer=4, second_links=4)"),
    # M265 (SECURITY, WP-134, files.md v1.13, ADR-0014 item 14): a refusal that is answered only
    # after more disk writes. After the refused link of the directory's tail the create asks for
    # the writes that free the new cluster, then returns the error.
    ("M265", "kernel/src/fs/fat32.rs",
     "                self.fat_set(tail, n)?;\n",
     "                if let Err(e) = self.fat_set(tail, n) {\n                    let _ = self.fat_set(n, 0);\n                    return Err(e);\n                }\n",
     ["TST-M3-FAT32-FAULT-ONE-CREATE", "TST-M3-FAT32-FAULT-CREATE-COPIES"], "SECURITY: a create whose link the disk refused goes on writing before it answers the error (files.md v1.12: it asks for no disk write after the refused one): with one write refused alone the line carries stopped=6 beside failed=8 and the host counts 3 lost clusters where 5 are pinned, since the new cluster is freed again (when the refused write is the link's second, the second FAT copy is left with the directory's tail linked to a free cluster until the next create: second_free=1, read since WP-138), TST-M3-FAT32-FAULT-ONE-CREATE FAIL (seen locally: TST-M3-FAT32-FAULT-CREATE fails too, by stopped=6 alone); TST-M3-FAT32-FAULT-CREATE-COPIES, which once its sweep has started judges nothing but the second copy's fields, FAIL by second_free=1 and second_longer=0"),
    # M264 (SECURITY, from WP-133's red team): the zeroing of a new cluster lands on the sector
    # after it. The count of disk writes does not change, and on an image whose free clusters
    # are zeros the create case read every number it reads without the fault; it now dirties
    # the clusters its growths take.
    ("M264", "kernel/src/fs/fat32.rs",
     "                        block::write(base + u64::from(i), &zero)?;\n",
     "                        block::write(base + 1 + u64::from(i), &zero)?;\n",
     ["TST-M3-FAT32-FAULT-CREATE", "TST-M3-FAT32-FAULT-ONE-CREATE"], "SECURITY: a new cluster is linked into a directory with the bytes it held before (the zeroing lands on the next sector, which on the lab's volume is the next cluster), and the directory lists names no create made: the line carries control=0 and retry_ok=7, TST-M3-FAT32-FAULT-CREATE FAIL, and TST-M3-FAT32-FAULT-ONE-CREATE FAIL with strays=195 beside them (seen locally when M3 had 48 cases: TST-M3-FAT32-FAULT-ONE-TRUNCATE fails too, by a message of fsck.fat on its image, and the other 46 pass)"),
    # M270..M272 (SECURITY, WP-106, RSK-027): the mount refuses a malformed boot sector with
    # K_E_FS_BAD_BPB, every bound in 64 bits (M269 is reserved for another item). M270: the data
    # region's start is summed in 32 bits again, wrapping.
    ("M270", "kernel/src/fs/fat32.rs",
     "        let data_start = u64::from(reserved) + u64::from(fats) * u64::from(fat_sectors);\n",
     "        let data_start = u64::from(reserved.wrapping_add(fats.wrapping_mul(fat_sectors)));\n",
     ["TST-M3-FAT32-BPB"], "SECURITY: a FAT size whose sum with the reserved sectors wraps 32 bits mounts with the data region over the first FAT (data start 64), over the reserved sectors (16) or over the boot sector (0): the lines carry sector=mul_wrap|clusters=131008|data_start=64, sector=add_wrap|clusters=131056|data_start=16 and sector=zero_start|clusters=131072|data_start=0, and the last refused=23|accepted=10|wrong=3, TST-M3-FAT32-BPB FAIL (seen locally on the case of 33 sectors)"),
    # M271: the check that the data region starts inside the volume is gone.
    ("M271", "kernel/src/fs/fat32.rs",
     "        if data_start >= total || total > capacity {\n",
     "        if total > capacity {\n",
     ["TST-M3-FAT32-BPB"], "SECURITY: a volume whose data region starts at or past its end is no longer refused by its own check: in the test kernel (overflow checks on) the cluster count's subtraction goes below zero and it panics; the release kernel's 64-bit subtraction wraps to a count the upper bound refuses. The panic (attempt to subtract with overflow) comes at the sector total0, after the line sector=fatsz16, exit 35, TST-M3-FAT32-BPB FAIL (seen locally)"),
    # M272: no upper bound on the cluster count.
    ("M272", "kernel/src/fs/fat32.rs",
     "        if !(65525..=0x0FFF_FFF5).contains(&clusters)\n",
     "        if clusters < 65525\n",
     ["TST-M3-FAT32-BPB"], "SECURITY: a volume of more than 0x0FFFFFF5 clusters mounts, so cluster numbers reach the bad mark and the end-of-chain marks: the lines carry sector=over_max|clusters=268435446|data_start=2097184 and sector=too_many|clusters=2147483615|data_start=2147483680, and the last refused=24|accepted=9|wrong=2, TST-M3-FAT32-BPB FAIL (seen locally on the case of 33 sectors)"),
    # M273 (SECURITY, from WP-106's red team): the FAT must hold an entry for every cluster number
    # up to the last, the two reserved entries included; without them a FAT one entry short passes.
    ("M273", "kernel/src/fs/fat32.rs",
     "            || (clusters + 2) * 4 > u64::from(fat_sectors) * SECTOR as u64\n",
     "            || clusters * 4 > u64::from(fat_sectors) * SECTOR as u64\n",
     ["TST-M3-FAT32-BPB"], "SECURITY: a FAT of 1008 sectors on a volume of 131071 sectors (129023 clusters, entries for 129025 numbers needed, 516100 bytes against 516096) mounts, and the last cluster's entry lies past the first FAT, in the second: the line carries sector=fat_small|clusters=129023|data_start=2048 and the last refused=25|accepted=8|wrong=1, TST-M3-FAT32-BPB FAIL (seen locally on the case of 33 sectors; the case as it was at 6673854b3, whose fat_small was two sectors short, passed under it)"),
    # M274 (SECURITY, from WP-106's red team): the mount judges the boot sector against a device of
    # any size, not the one it reads.
    ("M274", "kernel/src/fs/fat32.rs",
     "        Self::from_boot_sector(&b, block::capacity_sectors())\n",
     "        Self::from_boot_sector(&b, u64::MAX)\n",
     ["TST-M3-FAT32-BPB"], "SECURITY: a volume larger than its device mounts, so the kernel would address sectors past the disk: written to sector 0, the sectors spc8 (526280 sectors), big_fat (16842773) and max_ok (270532629) are mounted while the validation with the lab disk's 131072 sectors refuses them: their lines carry mount=0 and the last mount_same=30, TST-M3-FAT32-BPB FAIL (seen locally on the case of 33 sectors; the case as it was at 6673854b3, which compared the mount on the lab sector alone, passed under it)"),
    # M275 (SECURITY, from WP-106's close audit): the FAT's size in bytes is computed in 32 bits,
    # wrapping, so a FAT of 2^24 sectors or more is measured short.
    ("M275", "kernel/src/fs/fat32.rs",
     "            || (clusters + 2) * 4 > u64::from(fat_sectors) * SECTOR as u64\n",
     "            || (clusters + 2) * 4 > u64::from(fat_sectors.wrapping_mul(SECTOR as u32))\n",
     ["TST-M3-FAT32-BPB"], "SECURITY (the bound's own arithmetic, kept in 64 bits like the others; the wrapped size is never above the real one, so the mutant refuses volumes it should take and lets none through): the FAT's size in bytes wraps 32 bits, so a well-formed volume whose FAT is 2^24 sectors (2^33 bytes, wrapping to 0) is refused: the line carries sector=big_fat|refused=K_E_FS_BAD_BPB and the last refused=27|accepted=6|wrong=1, TST-M3-FAT32-BPB FAIL (seen locally; the case as it was at 695c5b5f0, with no FAT larger than 2097152 sectors, passed under it)"),
    # M276, M277 (WP-147, RSK-033): a write call on a stored first cluster that is no cluster of
    # the volume (1, or at or past its end) is refused before any disk write. M276 (SECURITY): the
    # guard without its test for 1.
    ("M276", "kernel/src/fs/fat32.rs",
     "        if file.first == 1 || file.first >= self.clusters + 2 {\n",
     "        if file.first >= self.clusters + 2 {\n",
     ["TST-M3-FAT32-BAD-FIRST"], "SECURITY: a write on an entry whose first cluster is 1 follows FAT entry 1: with the end mark the format left there it takes a cluster (five disk writes: both FAT copies, the zeroing, both FSInfo sectors) before it answers K_E_FS_CORRUPT, leaving the cluster lost; with entry 1 pointing at /HELLO.TXT's cluster it writes the bytes into that file and answers success; under a full volume it answers disk-full: the line carries one_writes=5, one_empty=0, one_link=512, one_link_writes=2, hello_ok=0 and one_full=K_E_FS_DISK_FULL, TST-M3-FAT32-BAD-FIRST FAIL (seen locally; the host checks then name a lost cluster and /HELLO.TXT's bytes)"),
    # M277 (not SECURITY): the guard without its test for the end. A write of bytes on such an
    # entry is still refused before any disk write, by the FAT read's own bound; only the empty
    # write, which asks the volume nothing, answers 0.
    ("M277", "kernel/src/fs/fat32.rs",
     "        if file.first == 1 || file.first >= self.clusters + 2 {\n",
     "        if file.first == 1 {\n",
     ["TST-M3-FAT32-BAD-FIRST"], "an empty write on an entry whose first cluster lies past the volume's end answers 0 instead of K_E_FS_CORRUPT; nothing is written and nothing else changes: the line carries past_end_empty=0 and far_empty=0, TST-M3-FAT32-BAD-FIRST FAIL (seen locally)"),
    # M278, M279 (not SECURITY): the end's test moved by one number. M278, one too high: the
    # first number past the last cluster escapes the guard, and only its empty write shows it.
    ("M278", "kernel/src/fs/fat32.rs",
     "        if file.first == 1 || file.first >= self.clusters + 2 {\n",
     "        if file.first == 1 || file.first > self.clusters + 2 {\n",
     ["TST-M3-FAT32-BAD-FIRST"], "an empty write on an entry whose first cluster is the first number past the volume's last cluster answers 0 instead of K_E_FS_CORRUPT; its write of bytes is still refused before any disk write by the FAT read's own bound and nothing else changes: the line carries past_end_empty=0 with far_empty=K_E_FS_CORRUPT, TST-M3-FAT32-BAD-FIRST FAIL (seen locally)"),
    # M279, one too low: the volume's last cluster number is refused as a first cluster. Written
    # `> self.clusters`, the form of `>= self.clusters + 1` the lint accepts.
    ("M279", "kernel/src/fs/fat32.rs",
     "        if file.first == 1 || file.first >= self.clusters + 2 {\n",
     "        if file.first == 1 || file.first > self.clusters {\n",
     ["TST-M3-FAT32-BAD-FIRST"], "a write call on an entry whose first cluster is the volume's last cluster is refused: the case's empty write on that number answers K_E_FS_CORRUPT instead of 0, and the line carries last_empty=K_E_FS_CORRUPT, TST-M3-FAT32-BAD-FIRST FAIL (seen locally)"),
    # M280 (not SECURITY; from the red team's pass): the guard's place before the range check.
    # The guard is silent when the offset is past the stored size, as if it stood after that
    # check: nothing is written either way, only the answer changes.
    ("M280", "kernel/src/fs/fat32.rs",
     "        if file.first == 1 || file.first >= self.clusters + 2 {\n",
     "        if (file.first == 1 || file.first >= self.clusters + 2) && offset <= file.size {\n",
     ["TST-M3-FAT32-BAD-FIRST"], "a write call whose offset is past the stored size, on an entry whose first cluster is 1, is answered by the range error instead of the corrupt-volume error; no disk write either way: the line carries one_past=K_E_FS_RANGE, TST-M3-FAT32-BAD-FIRST FAIL (seen locally)"),
    # M281 (SECURITY, WP-149, RSK-040, syscall.md v1.14): vmo_map asks READ for a mapping for
    # writing too, since a writable page on x86 is readable (K-3); the READ is dropped again.
    ("M281", "kernel/src/syscall/mod.rs",
     "            need = Rights(need.0 | Rights::WRITE.0 | Rights::READ.0);\n",
     "            need = Rights(need.0 | Rights::WRITE.0);\n",
     ["TST-M3-VMO-MAP-RIGHTS"], "SECURITY: a handle with MAP and WRITE and no READ maps the object for writing and reads its bytes through that mapping (K-3): the line carries write_noread=mapped and leak=1, TST-M3-VMO-MAP-RIGHTS FAIL (seen locally)"),
    # M282..M286 (WP-130, RSK-038): this harness's own worktree and the removal of a killed run's
    # leftovers, killed by TST-M0-005's EvidenceFreeWorktree cases. Each new text keeps its old
    # text inside it and each anchor below is split in two literals, so TST-M0-005's anchor guard
    # still finds every anchor once in the mutated harness: the kill is those cases' alone.
    ("M282", "tests/mutants.py", 'n != "evi' 'dence"', 'n != "evi' 'dence" or n',
     ["TST-M0-005"], "the run's worktree checks evidence/ out with every other tree (11 GB on disk on 2026-11-15)"),
    ("M283", "tests/mutants.py", "\n    remove_stale_" "worktrees()", "\n    remove_stale_" "worktrees() if False else None",
     ["TST-M0-005"], "a killed run's worktree and temporary directory are never removed at the next start"),
    ("M284", "tests/mutants.py", 'if lock_held(tmp / "lo' 'ck")', 'if lock_held(tmp / "lo' 'ck") and False',
     ["TST-M0-005"], "the removal at start ignores the lock and removes the worktree of a run that is still alive"),
    ("M285", "tests/mutants.py", "tmp.parent.resolve() != root or not tmp.name.starts" "with(PREFIX)",
     "False and (tmp.parent.resolve() != root or not tmp.name.starts" "with(PREFIX))",
     ["TST-M0-005"], "the removal at start takes every linked worktree of the repository, outside the harness's root and prefix too"),
    ("M286", "tests/mutants.py", 'lock = hold_lock(tmp / "lo' 'ck")', 'lock = hold_lock(tmp / "lo' 'ck"); lock.close()',
     ["TST-M0-005"], "a run lets its lock go at once, so another run's start removes its worktree while it runs"),
    # M287 (WP-151, L-016): import-ci-evidence stages the new run directories alone; the new text
    # keeps the anchor inside it, so the anchor occurs once in the mutated file too.
    ("M287", "tools/project.py", '"".join(f"evidence/{n}\\0" for n in new)',
     '"evidence\\0" if new else "".join(f"evidence/{n}\\0" for n in new)',
     ["TST-M0-007"], "the import checks the evidence branch's whole tree out again (13.7 GB on 2026-11-17), the directories already under evidence/ with the new ones"),
    # M288..M295 (WP-98): the merge of the gate's shard reports and the shard rule, killed by
    # TST-M0-005's ShardSelection and ShardMerge cases; as for M282..M286 each new text keeps its
    # anchor inside it and each anchor below is split in two literals. M288 is also stopped by the
    # union check, so the named reason kills it.
    ("M288", "tests/mutants.py", 'raise MergeRefused(f"shard {k}/{n} is miss' 'ing ({rel})")',
     'continue  # raise MergeRefused(f"shard {k}/{n} is miss' 'ing ({rel})")',
     ["TST-M0-005"], "the merge skips a missing shard report instead of refusing it by name"),
    ("M289", "tests/mutants.py", "if mid in wh" "ere", "if mid in wh" "ere and False",
     ["TST-M0-005"], "SECURITY (L-021): the merge accepts an id decided twice in a shard and keeps its later entry (a survivor's entry followed by a killed one hides it)"),
    ("M290", "tests/mutants.py", "summarize(mer" "ged)", 'summarize(mer' 'ged); merged["survived"] = reports[-1][2]["survived"]',
     ["TST-M0-005"], "SECURITY: the union's survivors are the last shard's alone, so a SECURITY survivor of another shard passes the gate"),
    ("M291", "tests/mutants.py", "verdict = gate_verdict(mer" "ged)",
     "verdict = gate_verdict(mer" "ged) or any(gate_verdict(dict(r)) for _, _, r in reports)",
     ["TST-M0-005"], "SECURITY: the gate passes when any shard passes on its own mutants, whatever the union's verdict"),
    ("M292", "tests/mutants.py", 'if r.get("run") != ' 'me', 'if r.get("run") != ' 'me and False',
     ["TST-M0-005"], "SECURITY: the merge takes shard reports of another run, attempt or sha (an older run's PASS)"),
    ("M293", "tests/mutants.py", "if set(where) != " "set(want)", "if set(where) != " "set(want) and False",
     ["TST-M0-005"], "SECURITY (L-021): the merge judges a union that is not the stage's mutants (a mutant in no shard, a SECURITY one too, is never run nor counted)"),
    ("M294", "tests/mutants.py", "% n == k" " - 1", "% n == k" " - 1 + 1",
     ["TST-M0-005"], "the shard rule is off by one: the mutants whose number is a multiple of N are in no shard"),
    ("M295", "tests/mutants.py", "if gate_shards is not " "None",
     "if gate_shards is not " "None and (REPO / shard_report(a.report, 1, 1)).parent.is_dir()",
     ["TST-M0-005"], "NAWAH_GATE_SHARDS set without its shard directory falls back to a full run instead of refusing"),
    # M296, M297 (SECURITY, WP-98, the audit of WP-96): two new run directories of one test id are
    # adopted or imported in turn and the last one's verdict stands, killed by TST-M0-007.
    ("M296", "tools/project.py", "clash = test_id_clash(found)", "clash = test_id_clash(found) and None",
     ["TST-M0-007"], "SECURITY: adopt-native adopts two new runs of one test id and the last one's verdict stands (a PASS covers a FAIL)"),
    ("M297", "tools/project.py", "clash = test_id_clash(new)", "clash = test_id_clash(new) and None",
     ["TST-M0-007"], "SECURITY: import-ci-evidence imports two new runs of one test id and the last one's verdict stands (a PASS covers a FAIL)"),
    ("M298", "tests/mutants.py", "summarize(mer" "ged)",
     'summarize(mer' 'ged); merged["ratio"] = sum(r["ratio"] for _, _, r in reports) / len(reports)',
     ["TST-M0-005"], "the union's ratio is the mean of the shards' ratios, not killed over valid counted over the union"),
    ("M299", "tests/mutants.py", 'if r["shard"].get("comp' 'lete") is not True',
     'if r["shard"].get("comp' 'lete") is not True and False',
     ["TST-M0-005"], "SECURITY (from the WP-98 review): the merge takes a shard whose run never finished (every mutant decided, then the final reset raised or the shard was stopped), so a gate FAIL can read as PASS"),
    # M300..M303 (WP-152): the gate's shard wiring in verify.yml, tooling mutants killed by
    # TST-M0-003 (MutationJob, MergeJob); each anchor occurs once in the clean file.
    ("M300", ".github/workflows/verify.yml", "    needs: [shard-1, shard-2, shard-3, shard-4, shard-5, shard-6, shard-7, shard-8, shard-9, shard-10, shard-11, shard-12]\n",
     "    needs: [shard-1, shard-2, shard-3, shard-4, shard-5, shard-6, shard-7, shard-8, shard-9, shard-10, shard-11]\n",
     ["TST-M0-003"], "job g no longer waits for shard 12: it can merge before that shard's report exists"),
    ("M301", ".github/workflows/verify.yml", '          NAWAH_GATE_SHARDS: "12"\n', '          NAWAH_GATE_SHARDS: "11"\n',
     ["TST-M0-003"], "job g merges eleven shard reports where twelve shard jobs ran"),
    ("M302", ".github/workflows/verify.yml",
     "    needs: [shard-1, shard-2, shard-3, shard-4, shard-5, shard-6, shard-7, shard-8, shard-9, shard-10, shard-11, shard-12]\n    if: ${{ !cancelled() }}",
     "    needs: [shard-1, shard-2, shard-3, shard-4, shard-5, shard-6, shard-7, shard-8, shard-9, shard-10, shard-11, shard-12]\n    if: always()",
     ["TST-M0-003"], "SECURITY: job g runs and writes the gate's verdict in a cancelled run (always() instead of !cancelled())"),
    ("M303", ".github/workflows/verify.yml",
     "        run: python3 -I tests/mutants.py --target pc-qemu --stage M6 --report build/mutants-m6-report.json --shard 1/12\n",
     "        run: python3 tools/project.py test --target host --suite M6-GATE\n",
     ["TST-M0-003"], "shard 1 runs the gate suite as a case: the whole gate and a second TST-M6-MUTANTS verdict beside g's"),
    # M304 (WP-152, L-023): the run's own record of the shard count it ran under.
    ("M304", "tools/project.py", "    if shards is not None", "    if shards is not None and False",
     ["TST-M0-007"], "a run written under NAWAH_GATE_SHARDS no longer says so in run.json: job g's TST-M6-MUTANTS evidence reads as a whole run of the gate"),
    # M309..M314 (WP-153, the run's critical path): job b, the slots' uploads of this run's
    # directories alone and the merge's slots, in verify.yml; TST-M0-003 (TestJobs, MergeJob).
    ("M309", ".github/workflows/verify.yml",
     "        env:\n          NAWAH_SCRATCH_EVIDENCE: ${{ runner.temp }}/m5-build-evidence\n", "",
     ["TST-M0-003"], "job b's build writes TST-M1-BUILD into slot b beside job a's: two new runs of one test, the merge refuses the run"),
    ("M310", ".github/workflows/verify.yml", "            evidence/*-${{ steps.rev.outputs.sha8 }}-*-a/\n", "            evidence/*-a/\n",
     ["TST-M0-003"], "job a uploads every committed -a directory of older runs again, so its upload and the merge's download grow with every run"),
    ("M311", ".github/workflows/verify.yml",
     "(slot g, named by the checked-out commit's first 8 hex)\n        # Not the older runs' committed directories of the slot (WP-153: evidence/*-<slot>/ took them all).\n        id: rev\n        if: always()\n        run: echo \"sha8=$(git rev-parse HEAD | cut -c1-8)\"",
     "(slot g, named by the checked-out commit's first 8 hex)\n        # Not the older runs' committed directories of the slot (WP-153: evidence/*-<slot>/ took them all).\n        id: rev\n        if: always()\n        run: echo \"sha8=$(git rev-parse HEAD | cut -c1-7)\"",
     ["TST-M0-003"], "job g's step rev keeps 7 characters of the sha, so its pattern matches no run directory and slot g arrives empty"),
    ("M312", ".github/workflows/verify.yml",
     "          for slot in a b g; do\n            d=\"incoming/evidence-$slot/evidence\"",
     "          for slot in a g; do\n            d=\"incoming/evidence-$slot/evidence\"",
     ["TST-M0-003"], "the merge adopts slots a and g alone: job b's M5 verdicts never reach the records"),
    ("M313", ".github/workflows/verify.yml", "  b:\n    # WP-153: the M5 guest suite",
     "  b:\n    needs: [a]\n    # WP-153: the M5 guest suite",
     ["TST-M0-003"], "job b waits for job a: M5 runs after a again and the critical path is back"),
    ("M314", ".github/workflows/verify.yml",
     "      - name: M6 guest suite (release image interactive boot; test-kernel hold case)\n",
     "      - name: M5 guest suite again\n        run: python3 tools/project.py test --target pc-qemu --suite M5\n      - name: M6 guest suite (release image interactive boot; test-kernel hold case)\n",
     ["TST-M0-003"], "the M5 guest suite runs in job a too: two slots carrying its verdicts"),
    ("M315", ".github/workflows/verify.yml",
     "            evidence/*-${{ steps.rev.outputs.sha8 }}-*-b/\n            build/pc-qemu/build-id.txt\n",
     "            evidence/*-${{ steps.rev.outputs.sha8 }}-*-b/\n",
     ["TST-M0-003"], "job b's upload has its one evidence line again: the artifact is rooted at evidence/, the merge finds no incoming/evidence-b/evidence/ and fails every run (the WP-153 review)"),
    # M316, M317 (WP-95): mutants.yml's gates after the baseline alone, and a dispatch naming no
    # gate refused; TST-M0-003 (MutationHarness).
    ("M316", ".github/workflows/mutants.yml",
     "        if: ${{ !cancelled() && steps.baseline.outcome == 'success' && contains(format(' {0} ', inputs.stages || 'M2 M3 M4 M5'), ' M3 ') }}\n",
     "        if: always() && contains(format(' {0} ', inputs.stages || 'M2 M3 M4 M5'), ' M3 ')\n",
     ["TST-M0-003"], "the M3 gate runs under always() again, after a failed baseline, on an image that never built or booted"),
    ("M317", ".github/workflows/mutants.yml",
     "          if [ \"$n\" -eq 0 ]; then echo \"::error title=Stages::'$STAGES' selects no gate (M2 M3 M4 M5 M6)\"; exit 1; fi\n", "",
     ["TST-M0-003"], "a dispatch whose stages input names no gate runs no gate and ends green, with nothing to import"),
    # M318, M319 (WP-95, option B): mutants.yml's host suites and its job's limit.
    ("M318", ".github/workflows/mutants.yml", "          for s in M0 M1 M3 M4 M5 M6; do\n", "          for s in M0 M1 M3 M4 M6; do\n",
     ["TST-M0-003"], "mutants.yml's host suites drop M5: its tests stay stale on a head that changed them, the strict check fails and the run is never imported"),
    ("M319", ".github/workflows/mutants.yml", "    timeout-minutes: 345\n", "    timeout-minutes: 300\n",
     ["TST-M0-003"], "the mutants job's limit falls back to 300, under what a run of all five gates and the host suites needs: the job can end before its strict check and publish"),
    # M320..M322 (the WP-95 review): the stages step's character check, the artifact of this run's
    # directories alone, the host suites after the baseline alone.
    ("M320", ".github/workflows/mutants.yml",
     "            *[!M2-6\\ ]*) echo \"::error title=Stages::'$STAGES' holds a character other than M, 2 to 6 and a space\"; exit 1 ;;\n",
     "            *[!M2-6[:space:]]*) echo \"::error title=Stages::'$STAGES' holds a character other than M, 2 to 6 and a space\"; exit 1 ;;\n",
     ["TST-M0-003"], "the stages step lets a tab or a newline through: the shell's loop splits on it, every gate's contains(' M3 ') does not, and the run ends green with no gate"),
    ("M321", ".github/workflows/mutants.yml", "            evidence/*-${{ steps.rev.outputs.sha8 }}-*/\n", "            evidence/\n",
     ["TST-M0-003"], "the mutants artifact takes the whole tracked evidence tree again (14.4 GB), inside the job's unmeasured minutes"),
    ("M322", ".github/workflows/mutants.yml", "        if: ${{ !cancelled() && steps.baseline.outcome == 'success' }}\n", "        if: ${{ !cancelled() }}\n",
     ["TST-M0-003"], "the host suites run after a failed baseline, on a lab that never built or booted"),
    # M323 (WP-107, RSK-028; config.md v1.3): configd's one exit for the handle a request carried.
    # Without it every token stays in configd's table, a replay's too, and about a thousand such
    # requests fill it (it then reads nothing); TST-M4-CONFIG-RETRY reads the count while it lives.
    ("M323", "user/apps/configd/src/main.rs",
     "                if let Some(h) = handle.take() {\n                    libnawah::handle_close(h);\n                }\n",
     "",
     ["TST-M4-CONFIG-RETRY"], "SECURITY: configd keeps the handle every request carried, a replayed one's and one whose reply cannot be written included, so a manifest service fills its handle table and config stops reading"),
    # M324 (WP-156, RSK-028; services.md v1.13 note): the manager's CONNECT reply to a service,
    # written or the client end closed. As it was, a requester that cannot take its reply left the
    # client end in the manager's table and the target's slot taken; TST-M4-SVC-CONNECT-NOREAD
    # reads both live counts across three such requests.
    ("M324", "user/apps/svcmgr/src/main.rs",
     "                            if libnawah::channel_write(c, b\"OK\", &[client]) != 0 {\n                                libnawah::handle_close(client);\n                            }\n",
     "                            libnawah::channel_write(c, b\"OK\", &[client]);\n",
     ["TST-M4-SVC-CONNECT-NOREAD"], "SECURITY: the manager ignores that it could not write a service's CONNECT reply and keeps the client end, so a requester that never reads fills the manager's table and takes the target's client slots"),
    # M325, M326 (WP-157, RSK-028; config.md v1.4): a user store is created only for a token that
    # may modify it, judged from the name before a slot is taken, and never by SUBSCRIBE, which
    # shows no token. M325 creates it for any modifying request, so a refused SET or IMPORT leaves
    # the store loaded; M326 creates it for a subscriber, so eight of them take the eight slots
    # and the user's own SET is refused. TST-M4-CONFIG-STORE-AUTHZ reads both.
    ("M325", "user/apps/configd/src/main.rs",
     "        let Some(i) = self.store_index(name, create) else {\n",
     "        let Some(i) = self.store_index(name, true) else {\n",
     ["TST-M4-CONFIG-STORE-AUTHZ"], "SECURITY: configd creates the user store a modifying request names before it judges the token, so a refused SET or IMPORT leaves a store loaded and eight of them take every user-store slot"),
    # M326 retired with WP-112 (config.md v1.6): SUBSCRIBE refuses every user store before it looks
    # one up, so creating one there is no longer reachable (an equivalent mutant); M437 guards the
    # refusal that replaced it.
    # M327 (WP-157): ADMIN is among the tokens a user store is created for (config.md §1). Not a
    # hole: without it an administrator is refused a store that is not loaded.
    ("M327", "user/apps/configd/src/main.rs",
     "            user_uid(name).is_some_and(|uid| token.perms & perm::ADMIN != 0 || uid == token.uid);\n",
     "            user_uid(name).is_some_and(|uid| uid == token.uid);\n",
     ["TST-M4-CONFIG-STORE-AUTHZ"], "an administrator's SET on a user store that is not loaded is refused: the store is created for the user's own token alone"),
    # M328..M331 (WP-157's review round). M328: the check of a loaded user store, which the
    # refusals above no longer reach (a store that is not loaded is refused before it): without
    # it any token modifies another user's loaded store. M329, M330: the bounds of the uid a store
    # name may carry (1 to 9999): with 0 a subscriber is given an empty slot, and above the bound
    # the name is taken for a store. M331: no free slot for a token that may create is
    # ERR INVALID (config.md v1.4), not the refusal's ERR ACCESS.
    ("M328", "user/apps/configd/src/main.rs",
     "            _ => admin || self.stores[i].uid == token.uid,\n",
     "            _ => true,\n",
     ["TST-M4-CONFIG-STORE-AUTHZ"], "SECURITY: configd lets any valid token modify a loaded user store, so one user overwrites another user's settings"),
    ("M329", "user/apps/configd/src/main.rs",
     "    (uid != 0 && uid <= u64::from(UID_MAX_PERSISTENT)).then_some(uid as u32)\n",
     "    (uid <= u64::from(UID_MAX_PERSISTENT)).then_some(uid as u32)\n",
     ["TST-M4-CONFIG-STORE-AUTHZ"], "user/0 names a store: a subscriber without a token is given an empty slot, whose subscription the next creation drops without closing its handle"),
    ("M330", "user/apps/configd/src/main.rs",
     "    (uid != 0 && uid <= u64::from(UID_MAX_PERSISTENT)).then_some(uid as u32)\n",
     "    (uid != 0 && uid <= u64::from(UID_MAX_PERSISTENT) * 10).then_some(uid as u32)\n",
     ["TST-M4-CONFIG-STORE-AUTHZ"], "a uid above 9999 names a user store, whose file name the volume's rule does not allow"),
    ("M331", "user/apps/configd/src/main.rs",
     "            return Err(if create || user_uid(name).is_none() {\n",
     "            return Err(if user_uid(name).is_none() {\n",
     ["TST-M4-CONFIG-STORE-AUTHZ"], "a token that may create a user store is answered ERR ACCESS when no slot is free, as if it were refused"),
    # M332..M334 (WP-108, RSK-028; net.md parts B and C): netd frees a client's sockets and resets
    # its connections wherever it frees the client's slot, in one function. M332 is the
    # reply-failure path as it was (the slot freed, nothing else): whoever takes the slot next
    # reads the closed client's datagrams and holds its connection, and its port stays taken.
    # M333 is the same for a peer closed while idle. M334 leaves the connections out of the one
    # cleanup. TST-M4-NET-CLIENT-DROP reads all three.
    ("M332", "user/apps/netd/src/main.rs",
     "                if libnawah::channel_write(c, &out_buf[..len], &[]) == ERR_PEER_CLOSED {\n                    st.drop_client(ci);\n                }\n",
     "                if libnawah::channel_write(c, &out_buf[..len], &[]) == ERR_PEER_CLOSED {\n                    libnawah::handle_close(c);\n                    st.clients[ci] = 0;\n                }\n",
     ["TST-M4-NET-CLIENT-DROP"], "SECURITY: netd frees the slot of a client whose reply cannot be written and keeps its sockets and connections, so the next client in that slot reads its datagrams and holds its connection"),
    ("M333", "user/apps/netd/src/main.rs",
     "            Err(ERR_PEER_CLOSED) => st.drop_client(ci),\n",
     "            Err(ERR_PEER_CLOSED) => {\n                libnawah::handle_close(c);\n                st.clients[ci] = 0;\n            }\n",
     ["TST-M4-NET-CLIENT-DROP"], "SECURITY: netd frees the slot of a client that closed while idle and keeps its sockets and connections, so its ports stay taken and the next client in that slot inherits them"),
    ("M334", "user/apps/netd/src/main.rs",
     "            if self.conns[cn].owner == ci {\n                self.tcp_abort(cn);\n",
     "            if self.conns[cn].owner == ci && false {\n                self.tcp_abort(cn);\n",
     ["TST-M4-NET-CLIENT-DROP"], "SECURITY: a closed client's TCP connections are not reset, so the next client in its slot holds them"),
    # M335 (WP-108's review round): the cleanup takes the closed client's connections alone.
    ("M335", "user/apps/netd/src/main.rs",
     "            if self.conns[cn].owner == ci {\n                self.tcp_abort(cn);\n",
     "            if true {\n                self.tcp_abort(cn);\n",
     ["TST-M4-NET-CLIENT-DROP"], "SECURITY: one client's close resets every client's TCP connections"),
    # M336..M340 (WP-158, RSK-028; config.md v1.5): a subscription belongs to the client that
    # asked for it, one per client and store, and goes with the client; SUBSCRIBE session is
    # refused. M336: a client's second SUBSCRIBE takes another slot, so eight fill the store and
    # the next client is refused. M337: the one cleanup leaves the subscriptions. M339, M340: the
    # two paths that free a client's slot as they were, the client end closed and nothing else.
    # M338: SUBSCRIBE session accepted, so a subscriber without a token hears a session key.
    ("M336", "user/apps/configd/src/main.rs",
     "            .find(|&s| st.subs[s] != 0 && usize::from(st.sub_client[s]) == ci)\n",
     "            .find(|&s| st.subs[s] != 0 && false)\n",
     ["TST-M4-CONFIG-SUBS"], "SECURITY: every SUBSCRIBE of one client takes another slot, so one client holds a store's eight subscriptions and the others are refused"),
    ("M337", "user/apps/configd/src/main.rs",
     "                if st.subs[s] != 0 && usize::from(st.sub_client[s]) == ci {\n                    libnawah::handle_close(st.subs[s]);\n",
     "                if st.subs[s] != 0 && false {\n                    libnawah::handle_close(st.subs[s]);\n",
     ["TST-M4-CONFIG-SUBS"], "SECURITY: a client that has gone keeps its subscriptions in configd, a handle and a slot each"),
    ("M338", "user/apps/configd/src/main.rs",
     "                if store == b\"session\" {\n                    out.put(b\"ERR ACCESS\");\n                    return None;\n                }\n",
     "",
     ["TST-M4-CONFIG-SUBS"], "SECURITY: SUBSCRIBE session is accepted without a token, so the subscriber hears the names and changes of every user's session keys"),
    ("M339", "user/apps/configd/src/main.rs",
     "                if sent == ERR_PEER_CLOSED {\n                    st.drop_client(ci);\n                }\n",
     "                if sent == ERR_PEER_CLOSED {\n                    libnawah::handle_close(c);\n                    st.clients[ci].chan = 0;\n                }\n",
     ["TST-M4-CONFIG-SUBS"], "SECURITY: configd frees the slot of a client whose reply cannot be written and keeps its subscriptions"),
    ("M340", "user/apps/configd/src/main.rs",
     "            Err(ERR_PEER_CLOSED) => st.drop_client(ci),\n",
     "            Err(ERR_PEER_CLOSED) => {\n                libnawah::handle_close(c);\n                st.clients[ci].chan = 0;\n            }\n",
     ["TST-M4-CONFIG-SUBS"], "SECURITY: configd frees the slot of a client that closed while idle and keeps its subscriptions"),
    # M342..M344 (WP-101, REQ-M6-004; services.md v1.14, ADR-0023): APPS and LAUNCH on a service's
    # boot channel are for the vouched session and desktop. M342: the requester is not checked,
    # so a plain service is given the registry and its LAUNCH is taken. M344: desktop is not
    # among the vouched. M343: an unknown request on a boot channel gets no reply, as before.
    ("M342", "user/apps/svcmgr/src/main.rs",
     "        if who != b\"session\" && who != b\"desktop\" {\n",
     "        if false {\n",
     ["TST-M6-LAUNCH-DENIED"], "SECURITY: the manager answers APPS and LAUNCH to any service, so a plain service reads the registry and asks for a launch"),
    ("M343", "user/apps/svcmgr/src/main.rs",
     "                    // repeated READY stays unanswered).\n                    libnawah::channel_write(c, b\"ERR BAD_REQUEST\", &[]);\n",
     "                    // repeated READY stays unanswered).\n",
     ["TST-M6-LAUNCH-DENIED"], "an unknown request on a service's boot channel gets no reply"),
    ("M344", "user/apps/svcmgr/src/main.rs",
     "        if who != b\"session\" && who != b\"desktop\" {\n",
     "        if who != b\"session\" {\n",
     ["TST-M6-LAUNCH-DENIED"], "the desktop is refused APPS and LAUNCH: the session alone is vouched"),
    # M345 (WP-101's review round): an entry enters the registry under its own file's name alone
    # (apps.md §4, FILE_NAME); the case's lab entry ZED.APP carries the id `other`.
    ("M345", "user/apps/svcmgr/src/main.rs",
     "            if let Ok(app) = one.add(file, &bytes[..n]) {\n",
     "            if let Ok(app) = nawah_apps::parse(&bytes[..n]) {\n",
     ["TST-M6-LAUNCH-DENIED"], "an entry is registered whatever its file is named, so a file that is not the id's own brings an application into the registry"),
    # M346..M357 (WP-161, REQ-M6-004; services.md v1.15, ADR-0023 item 1): the launch. The case's
    # line reads the applications the manager started (TST-M6-APP-SPAWN).
    ("M346", "user/apps/svcmgr/src/main.rs",
     "        match libnawah::process_spawn_in(job, elf, &[theirs]) {\n",
     "        match libnawah::process_spawn(elf, &[theirs]) {\n",
     ["TST-M6-APP-SPAWN"], "SECURITY: an application is started in the manager's own job, the root, so ending the job made for it ends nothing and what it left behind stays"),
    ("M347", "user/apps/svcmgr/src/main.rs",
     "        match libnawah::process_spawn_in(job, elf, &[theirs]) {\n",
     "        match libnawah::process_spawn_in(job, elf, &[theirs, libnawah::handle_duplicate(self.root_job, libnawah::handle_rights(self.root_job) as u32).unwrap_or(0)]) {\n",
     ["TST-M6-APP-SPAWN"], "SECURITY: an application is handed a copy of the root job beside its boot channel"),
    ("M348", "user/apps/svcmgr/src/main.rs",
     "        libnawah::job_kill(app.job);\n", "",
     ["TST-M6-APP-SPAWN"], "SECURITY: an application's job is not ended at its exit, so a process it started outlives it"),
    ("M349", "user/apps/svcmgr/src/main.rs",
     "const MAX_RUNNING: usize = 8;\n", "const MAX_RUNNING: usize = 9;\n",
     ["TST-M6-APP-SPAWN"], "SECURITY: a ninth application is started: the table's bound is not the contract's"),
    ("M350", "user/apps/svcmgr/src/main.rs",
     "                    let taken = |a: &Running| a.process.is_some() && a.num == self.last_num;\n",
     "                    let taken = |_: &Running| false;\n",
     ["TST-M6-APP-SPAWN"], "SECURITY: a number a running application carries is given again, so two applications run under one number"),
    ("M351", "user/apps/svcmgr/src/main.rs",
     "const APP_NUM_MAX: u8 = 99;\n", "const APP_NUM_MAX: u8 = 100;\n",
     ["TST-M6-APP-SPAWN"], "the circle of numbers ends at 100: an identity of three digits"),
    ("M352", "user/apps/svcmgr/src/main.rs",
     "                libnawah::handle_close(theirs);\n", "",
     ["TST-M6-APP-SPAWN"], "a launch that failed leaves the application's end of the channel in the manager's table"),
    ("M353", "user/apps/svcmgr/src/main.rs",
     "                libnawah::handle_close(ours);\n                libnawah::handle_close(job);\n",
     "                libnawah::handle_close(ours);\n",
     ["TST-M6-APP-SPAWN"], "a launch that failed leaves the job made for it"),
    ("M354", "user/apps/svcmgr/src/main.rs",
     "                if nh == 1 {\n                    libnawah::handle_close(hs[0]);\n                }\n                if let Some(name) = buf[..n].strip_prefix(b\"CONNECT \") {\n                    self.app_connect(a, c, name);\n",
     "                if let Some(name) = buf[..n].strip_prefix(b\"CONNECT \") {\n                    self.app_connect(a, c, name);\n",
     ["TST-M6-APP-SPAWN"], "SECURITY: a handle an application sends on its boot channel stays in the manager's table"),
    ("M355", "user/apps/svcmgr/src/main.rs",
     "            Err(ERR_BUFFER_TOO_SMALL) if libnawah::channel_discard(c) => {}\n", "",
     ["TST-M6-APP-SPAWN"], "a message larger than a request closes the application's boot channel instead of being refused"),
    ("M356", "user/apps/svcmgr/src/main.rs",
     "        libnawah::handle_close(app.job);\n", "",
     ["TST-M6-APP-SPAWN"], "the handle of an application's job stays in the manager's table after its exit"),
    ("M357", "user/apps/svcmgr/src/main.rs",
     "        libnawah::channel_write(c, b\"ERR ACCESS\", &[]);\n    }\n\n    /// `CONNECT <name>` from application",
     "        let mut out = Out::new();\n        self.list(&mut out);\n        libnawah::channel_write(c, out.bytes(), &[]);\n    }\n\n    /// `CONNECT <name>` from application",
     ["TST-M6-APP-SPAWN"], "SECURITY: whatever an application asks on its boot channel is answered with the services' listing instead of being refused"),
    # M358..M361 (WP-161's review round, the red team's survivors): an application that closes
    # its boot channel and stays (the lab entry `closer`), and a request carrying two handles.
    ("M358", "user/apps/svcmgr/src/main.rs",
     "                libnawah::handle_close(c);\n                self.running[a].chan = None;\n",
     "                libnawah::handle_close(c);\n",
     ["TST-M6-APP-SPAWN"], "SECURITY: an application that closes its boot channel ends the manager, which then waits on a closed handle"),
    ("M359", "user/apps/svcmgr/src/main.rs",
     "                libnawah::handle_close(c);\n                self.running[a].chan = None;\n",
     "                self.running[a].chan = None;\n",
     ["TST-M6-APP-SPAWN"], "the manager's end of a boot channel its application closed stays in the manager's table"),
    ("M360", "user/apps/svcmgr/src/main.rs",
     "        let Some(place) = self.running.iter().position(|a| a.process.is_none()) else {\n",
     "        let Some(place) = self.running.iter().position(|a| a.chan.is_none()) else {\n",
     ["TST-M6-APP-SPAWN"], "SECURITY: the place of an application that closed its boot channel is given to another, so the first is watched no more and its job is never ended"),
    ("M361", "user/apps/svcmgr/src/main.rs",
     "        let Some(c) = self.running[a].chan else {\n            return;\n        };\n        let mut buf = [0u8; 64];\n        let mut hs = [0u32; 1];\n",
     "        let Some(c) = self.running[a].chan else {\n            return;\n        };\n        let mut buf = [0u8; 64];\n        let mut hs = [0u32; 4];\n",
     ["TST-M6-APP-SPAWN"], "SECURITY: a request of an application that carries two handles is read, and both stay in the manager's table"),
    # M362..M377 (WP-165, the owner's note of 2026-11-19): what docs/project-state.json says of the
    # next step and of the waiting decisions, in tools/project.py; killed by TST-M0-001.
    ("M362", "tools/project.py",
     "        task = next_in_order(by_id, order or [])\n",
     "        task = next((w for w in work_items if w[\"status\"] == \"planned\"\n                     and all(by_id.get(d, {}).get(\"status\") == \"done\" for d in w[\"depends_on\"])), None)\n",
     ["TST-M0-001"], "the next step is the file's first ready item again, whatever the owner's order names"),
    ("M363", "tools/project.py",
     "            if dep is None or dep[\"id\"] in path:\n                return w\n            w = dep\n",
     "            return w\n",
     ["TST-M0-001"], "an ordered item that waits for a dependency is written as the next step"),
    ("M364", "tools/project.py",
     "        ps[\"pending_decision_ids\"] = open_decisions(load_json(decisions)[\"records\"])\n",
     "        pass\n",
     ["TST-M0-001"], "a checkpoint leaves the list of waiting decisions as it was written by hand"),
    ("M365", "tools/project.py",
     "            (pb.err if pb.strict else pb.warn)(\"project-state\", msg + \" (checkpoint pending)\")\n",
     "            pb.warn(\"project-state\", msg + \" (checkpoint pending)\")\n",
     ["TST-M0-001"], "a state file that contradicts the records passes the strict check"),
    ("M366", "tools/project.py",
     "                pb.err(w, f\"blocker names {dec}, which is not an open decision\")\n",
     "                pass\n",
     ["TST-M0-001"], "a work item keeps as its blocker a decision that was answered"),
    ("M367", "tools/project.py",
     "    return [d[\"id\"] for d in decisions if d[\"status\"] == \"open\"]\n",
     "    return [d[\"id\"] for d in decisions if d[\"status\"] != \"withdrawn\"]\n",
     ["TST-M0-001"], "an answered decision is listed as waiting for the owner"),
    ("M368", "tools/project.py",
     "        if value is not None or key == \"current_task\":\n",
     "        if value is not None:\n",
     ["TST-M0-001"], "with the whole order done a checkpoint leaves the last task as the current one"),
    ("M369", "tools/project.py",
     "        elif in_section and re.match(",
     "        elif re.match(",
     ["TST-M0-001"], "the order is read from the fifth item of any section of the methodology"),
    # M370..M377 (WP-165's review round): the forms of records and of the order's line that the
    # first cases did not have.
    ("M370", "tools/project.py",
     "            seen.add(w[\"id\"]); w = by_id.get(w.get(\"superseded_by\"))\n",
     "            seen.add(w[\"id\"]); w = None\n",
     ["TST-M0-001"], "a superseded item of the order hides the item that took its place"),
    ("M371", "tools/project.py",
     "    unfinished = lambda w: w is not None and w[\"status\"] != \"done\"\n",
     "    unfinished = lambda w: w[\"status\"] != \"done\"\n",
     ["TST-M0-001"], "an id the records do not hold stops the tool instead of being passed over"),
    ("M372", "tools/project.py",
     "for i in w[\"depends_on\"]) if unfinished(d)), None)\n",
     "for i in reversed(w[\"depends_on\"])) if unfinished(d)), None)\n",
     ["TST-M0-001"], "of two dependencies that are not done the last one written is the next step"),
    ("M373", "tools/project.py",
     "            in_section = line.startswith(\"## 7.\")\n",
     "            in_section = line.startswith(\"## 7\")\n",
     ["TST-M0-001"], "the order is read from a section whose number only begins with 7"),
    ("M374", "tools/project.py",
     "re.match(r\"5\\.\\s+\\*\\*الترتيب:\\*\\*\", line)",
     "re.match(r\"\\d+\\.\\s+\\*\\*الترتيب:\\*\\*\", line)",
     ["TST-M0-001"], "the order is read from any item of section 7 that carries the label"),
    ("M375", "tools/project.py",
     "        for dec in re.findall(r\"DEC-\\d+\", wi[\"blocker\"] or \"\"):\n",
     "        for dec in re.findall(r\"^DEC-\\d+$\", wi[\"blocker\"] or \"\"):\n",
     ["TST-M0-001"], "a decision named inside a blocker's text is not judged, only one named alone"),
    ("M376", "tools/project.py",
     "            if dep is None or dep[\"id\"] in path:\n",
     "            if dep is None:\n",
     ["TST-M0-001"], "a cycle of dependencies makes the tool run without end instead of ending where the cycle closes"),
    ("M377", "tools/project.py",
     "    head = f\"blocked ({task['blocker']}): \" if task[\"status\"] == \"blocked\" else \"\"\n",
     "    head = \"\"\n",
     ["TST-M0-001"], "a blocked item is written as the next step with no word that it is blocked"),
    # M140, M142, M378..M381 (WP-162, REQ-M6-004; services.md v1.16, ADR-0023 item 1): an
    # application's CONNECT, killed by TST-M6-APP-CONNECT-DENIED (the names `config` is given and
    # the applications' traces, required markers of the case).
    ("M140", "user/apps/svcmgr/src/main.rs",
     "            msg.put(b\"CONNECT app:\");\n",
     "            msg.put(b\"CONNECT \");\n",
     ["TST-M6-APP-CONNECT-DENIED"], "SECURITY: the service is told the application's id and number without the app: prefix, a name that can read as a service's"),
    ("M142", "user/apps/svcmgr/src/main.rs",
     "            .position(|d| d.as_bytes() == name)\n",
     "            .position(|d| d.as_bytes() == name)\n            .or(Some(1))\n",
     ["TST-M6-APP-CONNECT-DENIED"], "SECURITY: a name outside the allow-list is taken for config's place, so an application connects to the session"),
    ("M378", "user/apps/svcmgr/src/main.rs",
     "            .filter(|&b| self.app_deps[k] & (1 << b) != 0);\n",
     "            .filter(|_| true);\n",
     ["TST-M6-APP-CONNECT-DENIED"], "SECURITY: an application connects to an allowed service its entry does not declare"),
    ("M379", "user/apps/svcmgr/src/main.rs",
     "        if app.grants & (1 << b) != 0 || held >= APP_CONNECT_MAX {\n",
     "        if held >= APP_CONNECT_MAX {\n",
     ["TST-M6-APP-CONNECT-DENIED"], "an application is granted a second connection to the same service"),
    ("M380", "user/apps/svcmgr/src/main.rs",
     "const APP_CONNECT_MAX: usize = 4;\n",
     "const APP_CONNECT_MAX: usize = 5;\n",
     ["TST-M6-APP-CONNECT-DENIED"], "the running applications together are granted five connections to a service"),
    ("M381", "user/apps/svcmgr/src/main.rs",
     "                self.running[a].grants |= 1 << b;\n",
     "",
     ["TST-M6-APP-CONNECT-DENIED"], "SECURITY: a grant is not counted, so neither bound holds and applications take every place of a service"),
    # M382..M384 (WP-162's review round): the three single edits the red team found unkilled.
    ("M382", "user/apps/svcmgr/src/main.rs",
     "                self.running[a].grants |= 1 << b;\n",
     "                self.running[a].grants = 1 << b;\n",
     ["TST-M6-APP-CONNECT-DENIED"], "SECURITY: a grant replaces the one before, so an application declaring two services alternates between them without bound"),
    ("M383", "user/apps/svcmgr/src/main.rs",
     "                self.app_deps[self.apps_n] = app.deps.bits();\n",
     "                self.app_deps[self.apps_n] = 2;\n",
     ["TST-M6-APP-CONNECT-DENIED"], "SECURITY: every entry is taken to declare config alone, whatever it declares"),
    ("M384", "user/apps/svcmgr/src/main.rs",
     "                if libnawah::channel_write(c, b\"OK\", &[client]) != 0 {\n                    libnawah::handle_close(client);\n",
     "                if libnawah::channel_write(c, b\"OK\", &[client]) != 0 {\n",
     ["TST-M6-APP-CONNECT-DENIED"], "SECURITY: the client end an application could not take stays in the manager, one handle per full queue"),
    # M141, M385..M387 (WP-102, REQ-M6-004; services.md v1.17, ADR-0023 item 1): the session's
    # job, killed by TST-M6-SESSION-JOB (M385 by TST-M6-APP-SPAWN too).
    ("M141", "user/apps/svcmgr/src/main.rs",
     "            libnawah::job_kill(j);\n",
     "",
     ["TST-M6-SESSION-JOB"], "SECURITY: END_SESSION lets the session's job go without killing it, so the ended session's applications run on"),
    ("M385", "user/apps/svcmgr/src/main.rs",
     "        let Ok(job) = libnawah::job_create(session) else {\n",
     "        let Ok(job) = libnawah::job_create(self.root_job) else {\n",
     ["TST-M6-SESSION-JOB", "TST-M6-APP-SPAWN"], "SECURITY: an application's job is made under the root job, out of the session's reach"),
    ("M386", "user/apps/svcmgr/src/main.rs",
     "        if self.services[i].name() != b\"session\" {\n            libnawah::channel_write(c, b\"ERR ACCESS\", &[]);\n            return;\n        }\n        let n = ",
     "        if false {\n            libnawah::channel_write(c, b\"ERR ACCESS\", &[]);\n            return;\n        }\n        let n = ",
     ["TST-M6-SESSION-JOB"], "SECURITY: any vouched service, the desktop among them, ends the session"),
    ("M387", "user/apps/svcmgr/src/main.rs",
     "        if let Some(j) = self.session_job.take() {\n",
     "        if let Some(j) = self.session_job {\n",
     ["TST-M6-SESSION-JOB"], "the ended session's dead job is kept, so every later LAUNCH fails"),
    # M392..M395 (WP-102's review round): the single edits the red team and the auditor found
    # the case did not kill before it gained `sessions`, the start order and ENDED 1.
    ("M392", "user/apps/svcmgr/src/main.rs",
     "        if self.services[i].name() != b\"session\" {\n            libnawah::channel_write(c, b\"ERR ACCESS\", &[]);\n            return;\n        }\n        let n = ",
     "        if self.services[i].name() == b\"desktop\" {\n            libnawah::channel_write(c, b\"ERR ACCESS\", &[]);\n            return;\n        }\n        let n = ",
     ["TST-M6-SESSION-JOB"], "SECURITY: every vouched service but the desktop ends the session"),
    ("M393", "user/apps/svcmgr/src/main.rs",
     "            libnawah::channel_write(c, b\"ERR ACCESS\", &[]);\n            return;\n        }\n        let n = ",
     "            libnawah::channel_write(c, b\"ERR ACCESS\", &[]);\n        }\n        let n = ",
     ["TST-M6-SESSION-JOB"], "SECURITY: another service's END_SESSION is refused and the session ended all the same"),
    ("M394", "user/apps/svcmgr/src/main.rs",
     "        out.num(n as u64);\n",
     "        out.num(2);\n",
     ["TST-M6-SESSION-JOB"], "ENDED tells two applications whatever ran"),
    ("M395", "user/apps/svcmgr/src/main.rs",
     "                Ok(j) => *self.session_job.insert(j),\n",
     "                Ok(j) => j,\n",
     ["TST-M6-SESSION-JOB", "TST-M6-APP-SPAWN"], "SECURITY: each LAUNCH makes a session job of its own that END_SESSION never sees, so the applications outlive the session"),
    # M388, M389, M396 (WP-167, REQ-M6-004; session.md v1.8): Sign out ends the session's job,
    # killed by TST-M6-LOGOUT-KILLS.
    ("M388", "user/apps/sessiond/src/main.rs",
     "        if !self.boot_send(b\"END_SESSION\", BootOp::End) {\n            libnawah::trace(b\"session|jobs=unsent\");\n        }\n",
     "",
     ["TST-M6-LOGOUT-KILLS"], "SECURITY: Sign out asks the manager for nothing, so the signed-out session's applications run on into the next"),
    ("M389", "user/apps/sessiond/src/main.rs",
     "            (Some(_), Some(n)) => t.put(b\"session|jobs=ended|apps=\").put(n),\n",
     "            (Some(_), Some(_)) => t.put(b\"session|jobs=ended|apps=\").put(b\"0\"),\n",
     ["TST-M6-LOGOUT-KILLS"], "the session traces that no application was ended whatever the manager answered"),
    ("M396", "user/apps/sessiond/src/main.rs",
     "        self.boot_ops[k] = Some(op);\n",
     "        self.boot_ops[k] = Some(BootOp::Connect);\n",
     ["TST-M6-LOGOUT-KILLS"], "the manager's answer to END_SESSION is taken for a CONNECT's, so its outcome is never traced (the job is ended all the same)"),
    # M397..M400 (WP-164, RSK-050; syscall.md v1.15): a job holds 32 live processes at most,
    # killed by TST-M6-JOB-BOUND.
    ("M397", "kernel/src/object/job.rs",
     "        if !self.is_root() && self.procs.load(Ordering::SeqCst) >= JOB_PROCESSES_MAX {\n",
     "        if false {\n",
     ["TST-M6-JOB-BOUND"], "SECURITY: no job is bounded, so one application takes every kernel stack"),
    ("M398", "kernel/src/sched/mod.rs",
     "            Some(o) => match o.job().admit() {\n",
     "            Some(_) => match crate::object::job::root().admit() {\n",
     ["TST-M6-JOB-BOUND"], "SECURITY: every process is counted in the root, which has no bound"),
    ("M399", "kernel/src/object/job.rs",
     "        self.0.procs.fetch_sub(1, Ordering::SeqCst);\n",
     "",
     ["TST-M6-JOB-BOUND"], "a reaped process keeps its place, so a job that reached the bound never starts again"),
    ("M400", "kernel/src/object/job.rs",
     "self.procs.load(Ordering::SeqCst) >= JOB_PROCESSES_MAX {",
     "self.procs.load(Ordering::SeqCst) > JOB_PROCESSES_MAX {",
     ["TST-M6-JOB-BOUND"], "a job holds 33 processes, one more than the bound"),
    # M401..M405 (WP-163, REQ-M6-004; services.md v1.18): LAUNCH is bounded in rate, killed by
    # TST-M6-LAUNCH-RATE (M405 from the review round's red team).
    ("M401", "user/apps/svcmgr/src/main.rs",
     "        *oldest = Some(now);\n",
     "",
     ["TST-M6-LAUNCH-RATE"], "SECURITY: no attempt is kept, so LAUNCH is never refused for its rate and a requester starts images as fast as it asks"),
    ("M402", "user/apps/svcmgr/src/main.rs",
     "            out.put(b\"ERR FULL\");\n            return;\n",
     "            out.put(b\"ERR FULL\");\n            self.launches[self.launch_next] = Some(libnawah::clock_ticks());\n            self.launch_next = (self.launch_next + 1) % LAUNCH_RATE_MAX;\n            return;\n",
     ["TST-M6-LAUNCH-RATE"], "a full table's refusal counts as an attempt, so retrying after Sign out fills the window"),
    ("M403", "user/apps/svcmgr/src/main.rs",
     "            out.put(b\"ERR BUSY\");\n            return;\n        }\n        *oldest = Some(now);\n",
     "            *oldest = Some(now);\n            self.launch_next = (self.launch_next + 1) % LAUNCH_RATE_MAX;\n            out.put(b\"ERR BUSY\");\n            return;\n        }\n        *oldest = Some(now);\n",
     ["TST-M6-LAUNCH-RATE"], "a refusal counts as an attempt, so a requester that retries is never let through"),
    ("M404", "user/apps/svcmgr/src/main.rs",
     "                Some(k) => self.launch(k, &mut out),\n                None => out.put(b\"ERR UNKNOWN\"),\n",
     "                Some(k) => self.launch(k, &mut out),\n                None if self.launches[self.launch_next].is_some_and(|t| libnawah::clock_ticks().saturating_sub(t) < LAUNCH_WINDOW) => out.put(b\"ERR BUSY\"),\n                None => out.put(b\"ERR UNKNOWN\"),\n",
     ["TST-M6-LAUNCH-RATE"], "an unknown id is answered ERR BUSY while the window is full, which the contract answers ERR UNKNOWN"),
    ("M405", "user/apps/svcmgr/src/main.rs",
     "            Err(e) => {\n                // Nothing was moved when the image is missing",
     "            Err(e) => {\n                self.launch_next = (self.launch_next + LAUNCH_RATE_MAX - 1) % LAUNCH_RATE_MAX;\n                self.launches[self.launch_next] = None;\n                // Nothing was moved when the image is missing",
     ["TST-M6-LAUNCH-RATE"], "SECURITY: a failed launch is not counted, so a requester repeats a missing or broken image, each a job, a channel and a read of up to 4 MiB, without limit"),
    # M406..M410 (WP-169, REQ-M6-004; services.md v1.19, session.md v1.9): LAUNCH needs an open
    # session, killed by TST-M6-SESSION-GATE (M410, the session's side, by TST-M6-LOGOUT-KILLS).
    ("M406", "user/apps/svcmgr/src/main.rs",
     "                Some(_) if !self.session_open => out.put(b\"ERR NO_SESSION\"),\n",
     "",
     ["TST-M6-SESSION-GATE"], "SECURITY: LAUNCH is answered whether a session is open or not, so an application starts before anyone signs in or after Sign out"),
    ("M407", "user/apps/svcmgr/src/main.rs",
     "        if self.services[i].name() != b\"session\" {\n            libnawah::channel_write(c, b\"ERR ACCESS\", &[]);\n            return;\n        }\n        self.session_open = true;\n",
     "        if self.services[i].name() != b\"session\" && self.services[i].name() != b\"desktop\" {\n            libnawah::channel_write(c, b\"ERR ACCESS\", &[]);\n            return;\n        }\n        self.session_open = true;\n",
     ["TST-M6-SESSION-GATE"], "SECURITY: the desktop opens the gate, so LAUNCH is answered while no one is signed in"),
    ("M408", "user/apps/svcmgr/src/main.rs",
     "        self.session_open = false;\n        if let Some(j) = self.session_job.take() {\n",
     "        if let Some(j) = self.session_job.take() {\n",
     ["TST-M6-SESSION-GATE"], "SECURITY: END_SESSION leaves the gate open, so a LAUNCH after Sign out makes a session the next user inherits"),
    ("M409", "user/apps/svcmgr/src/main.rs",
     "        if self.services[i].name() == b\"session\" {\n",
     "        if self.services[i].name() == b\"session\" && code != 0 {\n",
     ["TST-M6-SESSION-GATE"], "SECURITY: the session service's clean exit (a STOP, its channel closed) leaves the gate open, so the desktop launches while no session runs"),
    ("M411", "user/apps/svcmgr/src/main.rs",
     "        self.session_open = false;\n        if let Some(j) = self.session_job.take() {\n",
     "        if let Some(j) = self.session_job.take() {\n            self.session_open = false;\n",
     ["TST-M6-SESSION-GATE"], "SECURITY: END_SESSION closes the gate only when an application was launched, so a user who signs in and out without one leaves it open"),
    ("M412", "user/apps/svcmgr/src/main.rs",
     "                Some(_) if !self.session_open => out.put(b\"ERR NO_SESSION\"),\n",
     "                Some(_) if !self.session_open => {\n                    self.launches[self.launch_next] = Some(libnawah::clock_ticks());\n                    self.launch_next = (self.launch_next + 1) % LAUNCH_RATE_MAX;\n                    out.put(b\"ERR NO_SESSION\")\n                }\n",
     ["TST-M6-SESSION-GATE"], "a refusal for no session counts as a launch attempt, so LAUNCHes before sign-in refuse the signed-in user's first ERR BUSY"),
    ("M410", "user/apps/sessiond/src/main.rs",
     "                    if !self.boot_send(b\"BEGIN_SESSION\", BootOp::Begin) {\n                        libnawah::trace(b\"session|begin=unsent\");\n                    }\n",
     "",
     ["TST-M6-LOGOUT-KILLS"], "a sign-in begins no session, so every launch of the signed-in user is refused"),
    ("M413", "user/apps/sessiond/src/main.rs",
     "    if libnawah::channel_write(boot, b\"READY\", &[]) != 0 {\n        return 0xE5;\n    }\n    loop {\n",
     "    if libnawah::channel_write(boot, b\"READY\", &[]) != 0 {\n        return 0xE5;\n    }\n    let _ = s.boot_send(b\"BEGIN_SESSION\", BootOp::Begin);\n    loop {\n",
     ["TST-M6-LOGOUT-KILLS"], "SECURITY: the session begins one at boot, so the desktop launches on the sign-in screen"),
    ("M414", "user/apps/sessiond/src/main.rs",
     "        if !self.boot_send(b\"END_SESSION\", BootOp::End) {\n            libnawah::trace(b\"session|jobs=unsent\");\n        }\n",
     "        if !self.boot_send(b\"END_SESSION\", BootOp::End) {\n            libnawah::trace(b\"session|jobs=unsent\");\n        }\n        let _ = self.boot_send(b\"BEGIN_SESSION\", BootOp::Begin);\n",
     ["TST-M6-LOGOUT-KILLS"], "SECURITY: Sign out begins a session again, so the desktop launches on the sign-in screen and the next user inherits it"),
    # M480..M484 (WP-178, REQ-M6-004; session.md v1.12): no sign-in before the manager confirms
    # the end of the session before it, killed by TST-M6-LOGOUT-KILLS (the manager frozen at Sign
    # out, a sign-in refused, then thawed: ENDED 2 confirms and a sign-in typed again is taken).
    ("M480", "user/apps/sessiond/src/main.rs",
     "        if self.end != EndState::Confirmed {\n            self.login_held();\n",
     "        if false {\n            self.login_held();\n",
     ["TST-M6-LOGOUT-KILLS"], "SECURITY: a sign-in goes on while the end of the session before it is unconfirmed, so the next user signs in beside the previous one's applications"),
    ("M481", "user/apps/sessiond/src/main.rs",
     "        if op == BootOp::End {\n            self.end = EndState::Sent;\n",
     "        if op == BootOp::End {\n            self.end = EndState::Confirmed;\n",
     ["TST-M6-LOGOUT-KILLS"], "SECURITY: END_SESSION written counts as the end confirmed, so a hung manager's session is followed by the next sign-in"),
    ("M482", "user/apps/sessiond/src/main.rs",
     "        } else if count.is_some() {\n            EndState::Confirmed\n",
     "        } else if count.is_some() {\n            EndState::Refused\n",
     ["TST-M6-LOGOUT-KILLS"], "ENDED never confirms the end, so every sign-in after the first Sign out is refused for good (the recovery the case requires)"),
    ("M483", "user/apps/sessiond/src/main.rs",
     "        if self.end != EndState::Sent && !self.boot_send(b\"END_SESSION\", BootOp::End) {\n",
     "        if !self.boot_send(b\"END_SESSION\", BootOp::End) {\n",
     ["TST-M6-LOGOUT-KILLS"], "a held sign-in asks END_SESSION again while one still waits, so the manager ends an empty job a second time"),
    ("M484", "user/apps/sessiond/src/main.rs",
     "        self.logins_held += 1;\n",
     "        self.logins_held += 0;\n",
     ["TST-M6-LOGOUT-KILLS"], "ENDING never counts a held sign-in"),
    # M488 (WP-178, the review round of integ175178): the hold checked once the LOGIN is sent.
    ("M488", "user/apps/sessiond/src/main.rs",
     "        if self.end != EndState::Confirmed {\n            self.login_held();\n            return;\n        }\n        let mut name = [0u8; NAME_MAX];\n        let nn = self.dialog.value(self.ids.user, &mut name);\n        let mut pw = [0u8; 4 * TEXT_MAX];\n        let np = self.dialog.value(self.ids.password, &mut pw);\n        // The secret leaves the element at once; it lives in `pw` and the request only.\n        self.dialog.clear_value(self.ids.password);\n        let mut req = Out::new();\n        req.put(b\"LOGIN \").put(&name[..nn]).put(b\" \").put(&pw[..np]);\n        wipe(&mut pw);\n        let op = AuthOp::Login { name, len: nn };\n        let sent = self.auth_send(req.bytes(), false, op);\n        req.wipe();\n",
     "        let mut name = [0u8; NAME_MAX];\n        let nn = self.dialog.value(self.ids.user, &mut name);\n        let mut pw = [0u8; 4 * TEXT_MAX];\n        let np = self.dialog.value(self.ids.password, &mut pw);\n        // The secret leaves the element at once; it lives in `pw` and the request only.\n        self.dialog.clear_value(self.ids.password);\n        let mut req = Out::new();\n        req.put(b\"LOGIN \").put(&name[..nn]).put(b\" \").put(&pw[..np]);\n        wipe(&mut pw);\n        let op = AuthOp::Login { name, len: nn };\n        let sent = self.auth_send(req.bytes(), false, op);\n        req.wipe();\n        if self.end != EndState::Confirmed {\n            self.login_held();\n            return;\n        }\n",
     ["TST-M6-LOGOUT-KILLS"], "SECURITY: the hold comes after the LOGIN is written, so the next user's password reaches auth while the end of the session before is unconfirmed"),
    # M485 (WP-178, REQ-M6-004; services.md v1.21): the manager's stop ends the session's job,
    # killed by TST-M6-MANAGER-STOP (nest's IDLE child holds both ends of its channel).
    ("M485", "user/apps/svcmgr/src/main.rs",
     "                        if !m.on_control(now) {\n                            m.end_on_stop();\n",
     "                        if !m.on_control(now) {\n",
     ["TST-M6-MANAGER-STOP"], "SECURITY: the manager stops without ending the session's job, so an application that ignores its boot channel, or its child, outlives it"),
    # M487 (WP-178, REQ-M6-004; session.md v1.12): the manager gone with the end unconfirmed is
    # traced, killed by TST-M6-MANAGER-KILLED.
    ("M487", "user/apps/sessiond/src/main.rs",
     "                if self.end != EndState::Confirmed {\n                    let mut t = Out::new();\n                    t.put(b\"session|manager=gone|end=\")",
     "                if false {\n                    let mut t = Out::new();\n                    t.put(b\"session|manager=gone|end=\")",
     ["TST-M6-MANAGER-KILLED"], "the session ends with its manager gone and the end of the session's job unconfirmed, and traces nothing"),
    # M489 (WP-178, the reviewer's choice in issue #24, L-143): the session takes its manager's
    # loss for the end confirmed and stays, the trace kept (so the kill is not M487's missing
    # marker), killed by TST-M6-MANAGER-KILLED. Not SECURITY: auth exits with the manager, so
    # the case can show the session alive and never a sign-in taken.
    ("M489", "user/apps/sessiond/src/main.rs",
     "                    libnawah::trace(t.bytes());\n                }\n                false\n            }\n            Err(_) => true,\n",
     "                    libnawah::trace(t.bytes());\n                    self.end = EndState::Confirmed;\n                }\n                true\n            }\n            Err(_) => true,\n",
     ["TST-M6-MANAGER-KILLED"], "the session takes its manager's loss for the end of the session's job confirmed and stays alive after it"),
    # M492, M493 (WP-178, L-145; session.md v1.12): the manager's answer ENDED <n> read in the
    # manager's own form alone, killed on the host by TST-M6-ENDED-REPLY.
    ("M492", "user/nawah-apps/src/lib.rs",
     "    if digits.is_empty() || digits.len() > 10 {\n",
     "    if digits.len() > 10 {\n",
     ["TST-M6-ENDED-REPLY"], "ENDED with no count is taken for the manager's answer: anything_but_the_managers_form_is_refused fails, test result: FAILED. 2 passed; 1 failed"),
    ("M493", "user/nawah-apps/src/lib.rs",
     "        if !b.is_ascii_digit() {\n            return None;\n        }\n",
     "        if !b.is_ascii_digit() {\n            continue;\n        }\n",
     ["TST-M6-ENDED-REPLY"], "a count with other bytes in it is taken for the manager's answer: anything_but_the_managers_form_is_refused fails, test result: FAILED. 2 passed; 1 failed"),
    # M415, M416 (WP-172, REQ-M6-004; services.md v1.20): the session service's exit ends the
    # session's job, killed by TST-M6-SESSION-GATE.
    ("M415", "user/apps/svcmgr/src/main.rs",
     "            if let Some(job) = self.session_job.take() {\n                libnawah::job_kill(job);\n                libnawah::handle_close(job);\n            }\n",
     "",
     ["TST-M6-SESSION-GATE"], "SECURITY: the session's applications outlive the session service, and the next sign-in's user shares their job"),
    ("M416", "user/apps/svcmgr/src/main.rs",
     "                libnawah::job_kill(job);\n                libnawah::handle_close(job);\n",
     "                libnawah::job_kill(job);\n                self.session_job = Some(job);\n",
     ["TST-M6-SESSION-GATE"], "the session's job is killed at the session's exit but kept, so the next session's launches go to a dead job"),
    # M417, M418 (WP-173, REQ-M6-004; services.md v1.20): the session's exit ends its job however it comes,
    # killed by TST-M6-SESSION-RESTART (a RESTART: exit 0x40, the manager's state stopping). A third, a kill
    # skipped while stopping, is killed by the same reading as M417 and not registered (their evidence is one).
    ("M417", "user/apps/svcmgr/src/main.rs",
     "            if let Some(job) = self.session_job.take() {\n                libnawah::job_kill(job);\n                libnawah::handle_close(job);\n            }\n        }\n",
     "            if code == 0 {\n                if let Some(job) = self.session_job.take() {\n                    libnawah::job_kill(job);\n                    libnawah::handle_close(job);\n                }\n            }\n        }\n",
     ["TST-M6-SESSION-RESTART"], "SECURITY: the session's job is ended only at a clean exit, so a crashed, stopped or restarted session leaves its applications to the next one"),
    ("M418", "user/apps/svcmgr/src/main.rs",
     "            if let Some(job) = self.session_job.take() {\n                libnawah::job_kill(job);\n                libnawah::handle_close(job);\n            }\n        }\n        let s = &mut",
     "            if let Some(job) = self.session_job {\n                libnawah::job_kill(job);\n                libnawah::handle_close(job);\n            }\n        }\n        let s = &mut",
     ["TST-M6-SESSION-RESTART"], "the session's job is ended and its handle closed at the session's exit but kept, so the restarted session's launches fail"),
    # M419 to M421 (WP-173's review round): the crash path (a nonzero exit while ready, restarted
    # on failure), the gate after an unclean exit and the session's place in the manifest.
    ("M419", "user/apps/svcmgr/src/main.rs",
     "            if let Some(job) = self.session_job.take() {\n                libnawah::job_kill(job);\n                libnawah::handle_close(job);\n            }\n        }\n",
     "            if code == 0 || self.services[i].state == State::Stopping {\n                if let Some(job) = self.session_job.take() {\n                    libnawah::job_kill(job);\n                    libnawah::handle_close(job);\n                }\n            }\n        }\n",
     ["TST-M6-SESSION-RESTART"], "SECURITY: the session's job is ended at a clean exit or a stop alone, so a crashed session's applications pass to the session started again"),
    ("M420", "user/apps/svcmgr/src/main.rs",
     "        if self.services[i].name() == b\"session\" {\n            self.session_open = false;\n",
     "        if self.services[i].name() == b\"session\" {\n            self.session_open &= code != 0;\n",
     ["TST-M6-SESSION-RESTART"], "SECURITY: an unclean exit of the session leaves the gate open, so LAUNCH is answered before the next session begins"),
    ("M421", "user/apps/svcmgr/src/main.rs",
     "        if self.services[i].name() == b\"session\" {\n            self.session_open = false;\n",
     "        if i == 0 {\n            self.session_open = false;\n",
     ["TST-M6-SESSION-RESTART"], "SECURITY: the session's exit is known by its place in the manifest, not its name, so a session listed after another service closes nothing and kills nothing"),
    # M422 to M429 (WP-112, REQ-M4-004, config.md v1.6): a user store is read for its owner's or an
    # administrator's usable token alone, loaded on that read, and a refused read takes no slot.
    ("M422", "user/apps/configd/src/main.rs",
     "        if !reader.is_some_and(|t| t.perms & perm::ADMIN != 0 || t.uid == uid) {\n",
     "        if reader.is_some_and(|_| false) {\n",
     ["TST-M4-CONFIG-READ-LOAD"], "SECURITY: any request reads and loads any user store, with no token or another user's"),
    ("M423", "user/apps/configd/src/main.rs",
     "        if !reader.is_some_and(|t| t.perms & perm::ADMIN != 0 || t.uid == uid) {\n",
     "        if !reader.is_some_and(|t| t.uid == uid) {\n",
     ["TST-M4-CONFIG-READ-LOAD"], "an administrator is not found another user's store"),
    ("M424", "user/apps/configd/src/main.rs",
     "        let reader = token.filter(|t| t.usable());\n        if !reader",
     "        let reader = token;\n        if !reader",
     ["TST-M4-CONFIG-READ-LOAD"], "SECURITY: a revoked or expired token still reads its user's store"),
    ("M425", "user/apps/configd/src/main.rs",
     "            self.stores[i] = NO_STORE;\n            Err(REPLY_NOT_FOUND)\n",
     "            Err(REPLY_NOT_FOUND)\n",
     ["TST-M4-CONFIG-READ-LOAD"], "SECURITY: a read of a store no volume holds keeps its slot, so reads fill the table against the owners' writes"),
    ("M426", "user/apps/configd/src/main.rs",
     "                let persistent = token.uid != 0 && token.uid <= UID_MAX_PERSISTENT;\n",
     "                let persistent = false;\n",
     ["TST-M4-CONFIG-READ-LOAD"], "RESOLVE does not load the token's own user store, so a value on the volume is passed over"),
    ("M427", "user/apps/configd/src/main.rs",
     "            Some(uid) => self.user_store_for_read(uid, token),\n",
     "            Some(uid) => self\n                .user_store_for_read(uid, token)\n                .or_else(|_| self.store_index(name, false).ok_or(REPLY_NOT_FOUND)),\n",
     ["TST-M4-CONFIG-READ-LOAD"], "SECURITY: a refused GET or EXPORT still reads a user store that is loaded"),
    ("M428", "user/apps/configd/src/main.rs",
     "            .ok_or(REPLY_INVALID)?;\n",
     "            .ok_or(REPLY_NOT_FOUND)?;\n",
     ["TST-M4-CONFIG-READ-LOAD"], "a read with no free slot is answered not found instead of ERR INVALID"),
    ("M429", "user/apps/configd/src/main.rs",
     "                match self.store_for_read(store, token) {\n                    Ok(i) => {\n",
     "                match self\n                    .store_for_read(store, token)\n                    .or_else(|_| self.store_index(store, false).ok_or(REPLY_NOT_FOUND))\n                {\n                    Ok(i) => {\n",
     ["TST-M4-CONFIG-READ-LOAD"], "SECURITY: a refused EXPORT still lists a user store that is loaded"),
    # M430 to M437 (WP-112's review round): an unusable administrator's token, what a refused reader
    # learns of a full table, CONFIG_WRITE and a group of that uid, a loaded store when the table is
    # full, policy before the reader's store, the slots' generations kept by a read, and SUBSCRIBE.
    ("M430", "user/apps/configd/src/main.rs",
     "        let reader = token.filter(|t| t.usable());\n",
     "        let reader = token.filter(|t| t.usable() || t.perms & perm::ADMIN != 0);\n",
     ["TST-M4-CONFIG-READ-LOAD"], "SECURITY: an administrator's revoked or expired token still reads every user store"),
    ("M431", "user/apps/configd/src/main.rs",
     "        let reader = token.filter(|t| t.usable());\n",
     "        if !(3..STORES).any(|i| self.stores[i].uid == uid || self.stores[i].uid == 0) {\n            return Err(REPLY_INVALID);\n        }\n        let reader = token.filter(|t| t.usable());\n",
     ["TST-M4-CONFIG-READ-LOAD"], "SECURITY: a refused reader is told the table is full and the store not loaded"),
    ("M432", "user/apps/configd/src/main.rs",
     "        if !reader.is_some_and(|t| t.perms & perm::ADMIN != 0 || t.uid == uid) {\n",
     "        if !reader.is_some_and(|t| t.perms & (perm::ADMIN | perm::CONFIG_WRITE) != 0 || t.uid == uid) {\n",
     ["TST-M4-CONFIG-READ-LOAD"], "SECURITY: a token with CONFIG_WRITE reads every user's store"),
    ("M433", "user/apps/configd/src/main.rs",
     "        if !reader.is_some_and(|t| t.perms & perm::ADMIN != 0 || t.uid == uid) {\n",
     "        if !reader.is_some_and(|t| t.perms & perm::ADMIN != 0 || t.uid == uid || t.gid == uid) {\n",
     ["TST-M4-CONFIG-READ-LOAD"], "SECURITY: a token whose group number is a user's uid reads that user's store"),
    ("M434", "user/apps/configd/src/main.rs",
     "        if let Some(i) = (3..STORES).find(|&i| self.stores[i].uid == uid) {\n            return Ok(i);\n",
     "        (3..STORES).find(|&i| self.stores[i].uid == 0).ok_or(REPLY_INVALID)?;\n        if let Some(i) = (3..STORES).find(|&i| self.stores[i].uid == uid) {\n            return Ok(i);\n",
     ["TST-M4-CONFIG-READ-LOAD"], "a loaded user store is refused to its owner and an administrator when the table is full"),
    ("M435", "user/apps/configd/src/main.rs",
     "                let load = persistent && self.find(POLICY, key, token.uid).is_none();\n",
     "                let load = persistent;\n",
     ["TST-M4-CONFIG-READ-LOAD"], "RESOLVE loads the token's store before it looks at policy, so a full table stands before a policy value"),
    ("M436", "user/apps/configd/src/main.rs",
     "        if self.load(i) {\n            Ok(i)\n",
     "        if self.load(i) {\n            self.stores[i].slot_gen = [0; 2];\n            Ok(i)\n",
     ["TST-M4-CONFIG-READ-LOAD"], "a store a read loaded forgets its slots' generations, so its first write overwrites its only intact slot"),
    ("M437", "user/apps/configd/src/main.rs",
     "                if user_uid(store).is_some() {\n                    out.put(REPLY_ACCESS);\n                    return None;\n                }\n",
     "",
     ["TST-M4-CONFIG-READ-LOAD"], "SECURITY: SUBSCRIBE, which shows no token, is accepted on a loaded user store, which tells that it is loaded and its keys"),
    # M391, M438 to M442 (WP-168, session.md v1.10): the session's autostart from the user's store, killed by
    # TST-M6-LOGOUT-KILLS (its lab store CFGU1000.A lists nine ids: one launched, an unknown one, a missing
    # image, an invalid name, the cap of eight).
    ("M391", "user/apps/sessiond/src/main.rs",
     "                    || msg.starts_with(b\"ENDED \")\n                    || msg.starts_with(b\"OK app:\")\n",
     "                    || msg.starts_with(b\"ENDED \")\n",
     ["TST-M6-LOGOUT-KILLS"], "the manager's answer to a LAUNCH (OK app:<id>#<n>) is not taken for an answer, so the boot channel's queue slips (L-103)"),
    ("M438", "user/apps/sessiond/src/main.rs",
     "            if start == v.len() || a.taken == AUTOSTART_MAX {\n",
     "            if start == v.len() || a.taken > AUTOSTART_MAX {\n",
     ["TST-M6-LOGOUT-KILLS"], "the autostart takes a ninth id: more than eight applications start at a sign-in"),
    ("M439", "user/apps/sessiond/src/main.rs",
     "            if !app_id_ok(id) {\n",
     "            if !app_id_ok(id) && id.is_empty() {\n",
     ["TST-M6-LOGOUT-KILLS"], "SECURITY: an id the session does not check is asked: bytes of the user's store outside [a-z][a-z0-9]{0,7} reach the manager and the trace, where a | forges a field"),
    # M440 (the autostart's GET without the user's token) is not registered: killed on the scratch run of
    # 2026-11-21 with the very lines M396 leaves (no launch at the sign-in), so the case cannot tell them apart.
    ("M441", "user/apps/sessiond/src/main.rs",
     "        if answer == b\"ERR NOT_FOUND\" {\n",
     "        if answer == b\"NOT_FOUND\" {\n",
     ["TST-M6-LOGOUT-KILLS"], "a store or key that is not found is taken for an unavailable service"),
    ("M442", "user/apps/sessiond/src/main.rs",
     "                let over = ids_from(v, start);\n",
     "                let over = ids_from(v, v.len());\n",
     ["TST-M6-LOGOUT-KILLS"], "the ids past the eighth are not counted, so the trace hides that some were passed over"),
    # M500 to M504 (WP-175, session.md v1.11): the autostart's pauses, its stale answer and its channel to config
    # (the red team's S1, L-118, T1, S2 and G1 of WP-168's review round); killed by TST-M6-LOGOUT-KILLS's phases 4 to 6
    # (config held with sched::freeze_named across a Sign out, a lock and the elevation prompt). Not registered:
    # the state check alone dropped (the keyboard check still pauses a locked session, whose keyboard is the
    # session's), and the close after the GET's answer dropped (autostart_end closes the channel when it ends).
    ("M500", "user/apps/sessiond/src/main.rs",
     "        self.state == State::Unlocked && self.owner == Owner::Display && !self.want_display\n",
     "        self.state != State::NoSession && !self.want_display\n",
     ["TST-M6-LOGOUT-KILLS"], "SECURITY: the autostart runs while the session is locked (the red team's S1): its requests go on behind the lock screen, and nothing starts at the unlock"),
    ("M501", "user/apps/sessiond/src/main.rs",
     "        self.state == State::Unlocked && self.owner == Owner::Display && !self.want_display\n",
     "        self.state == State::Unlocked && !self.want_display\n",
     ["TST-M6-LOGOUT-KILLS"], "SECURITY: the elevation prompt does not pause the autostart (L-118): applications start while the prompt holds the keyboard"),
    ("M502", "user/apps/sessiond/src/main.rs",
     "        if at != self.changes {\n            a.step = AutoStep::Get;\n",
     "        if at > self.changes {\n            a.step = AutoStep::Get;\n",
     ["TST-M6-LOGOUT-KILLS"], "config's answer to a GET asked before a lock is applied after it (the red team's T1): the locked token's NOT_FOUND ends the autostart as none"),
    ("M503", "user/apps/sessiond/src/main.rs",
     "            libnawah::trace(b\"session|autostart=cancelled\");\n        }\n        self.autostart_end();\n",
     "            libnawah::trace(b\"session|autostart=cancelled\");\n        }\n",
     ["TST-M6-LOGOUT-KILLS"], "SECURITY: Sign out does not end the autostart (the red team's S2): the signed-out user's GET and its channel to config outlive the session into the next sign-in"),
    ("M504", "user/apps/sessiond/src/main.rs",
     "        self.autostart = None;\n        if self.config != 0 {\n",
     "        self.autostart = None;\n        if self.config == 0 {\n",
     ["TST-M6-LOGOUT-KILLS"], "the autostart's channel to config is not closed when it ends (the red team's G1): config holds one more handle after each sign-in whose store is not read"),
    # M443 to M456 (WP-170, RSK-051, syscall.md v1.16): a job other than the root holds 8192 pages at most,
    # the system keeps 64 MiB of the free frames for the kernel; killed by TST-M6-JOB-MEMORY.
    ("M443", "kernel/src/object/job.rs",
     "            take(&self.pages, n, JOB_PAGES_MAX)?;\n",
     "            take(&self.pages, n, u64::MAX)?;\n",
     ["TST-M6-JOB-MEMORY"], "SECURITY: a job's pages are counted but never refused, so one application takes the memory of all"),
    ("M444", "kernel/src/object/job.rs",
     "            if take(&CHARGED, n, USER_LIMIT.load(Ordering::SeqCst)).is_none() {\n",
     "            if take(&CHARGED, n, u64::MAX).is_none() {\n",
     ["TST-M6-JOB-MEMORY"], "SECURITY: the system limit is never applied, so jobs within their quotas together take the kernel's reserve"),
    ("M445", "kernel/src/object/job.rs",
     "                self.pages.fetch_sub(n, Ordering::SeqCst);\n                return None;\n",
     "                return None;\n",
     ["TST-M6-JOB-MEMORY"], "a charge the system refuses keeps the job's pages counted, so the job loses them for nothing"),
    ("M446", "kernel/src/object/job.rs",
     "        self.job.pages.fetch_sub(self.pages, Ordering::SeqCst);\n",
     "",
     ["TST-M6-JOB-MEMORY"], "a charge given back leaves the job's pages counted, so a job that frees its memory cannot take it again"),
    ("M447", "kernel/src/object/job.rs",
     "        CHARGED.fetch_sub(self.pages, Ordering::SeqCst);\n",
     "",
     ["TST-M6-JOB-MEMORY"], "a charge given back leaves the system's count, so the system limit closes in on every job"),
    ("M448", "kernel/src/syscall/mod.rs",
     "Vmo::new_in(size, &sched::current_job())",
     "Vmo::new(size)",
     ["TST-M6-JOB-MEMORY"], "SECURITY: vmo_create charges nothing, so an application takes the system's frames through memory objects"),
    ("M449", "kernel/src/user.rs",
     "        .charge(elf::pages_needed(image)?)\n",
     "        .charge(0)\n",
     ["TST-M6-JOB-MEMORY"], "SECURITY: an image's pages are not charged, so an image larger than the quota loads"),
    ("M450", "kernel/src/user.rs",
     "    us.hold(charge);\n",
     "    drop(charge);\n",
     ["TST-M6-JOB-MEMORY"], "SECURITY: an image's charge is given back at once, so the image's pages count for nothing while it runs"),
    ("M451", "kernel/src/mm/addrspace.rs",
     "        drop(self.charge.take());\n        debug_assert!(freed >= pages);\n",
     "        core::mem::forget(self.charge.take());\n        debug_assert!(freed >= pages);\n",
     ["TST-M6-JOB-MEMORY"], "an image's pages never come back to its job when its process ends"),
    ("M452", "kernel/src/object/mod.rs",
     "        drop(self.charge.take());\n        LIVE_VMOS.fetch_sub(1, Ordering::Relaxed);\n",
     "        core::mem::forget(self.charge.take());\n        LIVE_VMOS.fetch_sub(1, Ordering::Relaxed);\n",
     ["TST-M6-JOB-MEMORY"], "a memory object's pages never come back to its job when it goes"),
    ("M453", "kernel/src/kmain.rs",
     "    crate::object::job::fix_user_limit(mm::pmm::stats().free_frames);\n",
     "",
     ["TST-M6-JOB-MEMORY"], "SECURITY: the system limit is never set, so no reserve is kept for the kernel"),
    ("M454", "kernel/src/object/job.rs",
     "pub const KERNEL_RESERVE_FRAMES: u64 = 16384;\n",
     "pub const KERNEL_RESERVE_FRAMES: u64 = 0;\n",
     ["TST-M6-JOB-MEMORY"], "SECURITY: the system limit keeps no reserve, so applications take the frames the kernel needs"),
    ("M455", "kernel/src/loader/elf.rs",
     "    let mut pages = STACK_PAGES;\n",
     "    let mut pages = 0;\n",
     ["TST-M6-JOB-MEMORY"], "an image's stack pages are not counted in its charge"),
    ("M456", "kernel/src/object/job.rs",
     "filter(|&t| t <= max)",
     "filter(|&t| t < max)",
     ["TST-M6-JOB-MEMORY"], "a job cannot take its last page: the quota is one page short"),
    # M457 to M470 (WP-176, RSK-051, syscall.md v1.17): what channels hold is charged to the
    # job that made or wrote it, a queue grows fallibly, and a cycle of channels is refused at transfer;
    # killed by TST-M6-JOB-MEMORY (its lines chan, heap, chan_job and chan_end, and the lab role chan).
    ("M457", "kernel/src/syscall/mod.rs",
     "channel::charge_message(&job, len, nh)",
     "channel::charge_message(&job, 0, 0)",
     ["TST-M6-JOB-MEMORY"], "SECURITY: channel_write charges nothing, so an application fills the kernel's heap through message queues"),
    ("M458", "kernel/src/syscall/mod.rs",
     "    let (a, b) = channel::create_in(&sched::current_job()).ok_or(ERR_NO_RESOURCES)?;\n",
     "    let (a, b) = channel::create();\n",
     ["TST-M6-JOB-MEMORY"], "SECURITY: channel_create charges nothing, so channels without number hold their queues outside every quota"),
    ("M459", "kernel/src/object/channel.rs",
     "pub const CHANNEL_PAGES: u64 = 5;\n",
     "pub const CHANNEL_PAGES: u64 = 2;\n",
     ["TST-M6-JOB-MEMORY"], "SECURITY: a channel's small heap blocks are not counted, so its state and endpoints pin pages outside the quota"),
    ("M460", "kernel/src/object/channel.rs",
     "    u64::from(len > 0) + u64::from(nh > 0)\n",
     "    u64::from(len > 0)\n",
     ["TST-M6-JOB-MEMORY"], "SECURITY: a message's handles are free, so empty messages carrying handles pin pages without count"),
    ("M461", "kernel/src/object/channel.rs",
     "        peer.queue.push_back(Queued { msg, charge });\n",
     "        drop(charge);\n        peer.queue.push_back(Queued { msg, charge: None });\n",
     ["TST-M6-JOB-MEMORY"], "SECURITY: a message's charge comes back when it is queued, so a waiting message counts for nothing"),
    ("M462", "kernel/src/object/channel.rs",
     "        peer.queue\n            .try_reserve(1)\n            .map_err(|_| ChannelError::NoMemory)?;\n",
     "",
     ["TST-M6-JOB-MEMORY"], "SECURITY: a queue grows infallibly again, so a heap with no frame left stops the kernel on a write"),
    ("M463", "kernel/src/syscall/mod.rs",
     "if other.same_channel(&ep) || !other.may_travel() {",
     "if other.same_channel(&ep) {",
     ["TST-M6-JOB-MEMORY"], "SECURITY: a cycle of two channels forms, and its memory and charge outlive the job that made it"),
    ("M464", "kernel/src/object/channel.rs",
     "            .any(|q| carries_channel(&q.msg))\n",
     "            .take(1)\n            .any(|q| carries_channel(&q.msg))\n",
     ["TST-M6-JOB-MEMORY"], "SECURITY: the cycle check sees the first queued message alone, so an end behind a message of bytes closes a cycle"),
    ("M465", "kernel/src/object/channel.rs",
     "        drop(self.charge.take());\n        LIVE_CHANNELS.fetch_sub(1, Ordering::Relaxed);\n",
     "        core::mem::forget(self.charge.take());\n        LIVE_CHANNELS.fetch_sub(1, Ordering::Relaxed);\n",
     ["TST-M6-JOB-MEMORY"], "SECURITY: a channel's pages never come back once both its ends are gone, so one application fills the system limit for every job"),
    ("M466", "kernel/src/object/channel.rs",
     "            drop(charge);\n        }\n        drop(work);\n",
     "            core::mem::forget(charge);\n        }\n        drop(work);\n",
     ["TST-M6-JOB-MEMORY"], "SECURITY: a dropped message's pages never come back, so one application fills the system limit for every job"),
    ("M467", "kernel/src/syscall/mod.rs",
     "    drop(msg.bytes);\n    drop(charge);\n",
     "    drop(msg.bytes);\n    core::mem::forget(charge);\n",
     ["TST-M6-JOB-MEMORY"], "SECURITY: a message read never gives its pages back, so one application fills the system limit for every job"),
    ("M468", "kernel/src/object/channel.rs",
     "    bytes\n        .try_reserve_exact(len)\n        .map_err(|_| ChannelError::NoMemory)?;\n",
     "",
     ["TST-M6-JOB-MEMORY"], "SECURITY: a message's bytes are taken infallibly again, so a heap with no frame left stops the kernel on a write"),
    ("M469", "kernel/src/loader/mod.rs",
     ".charge((size as u64).div_ceil(4096))",
     ".charge(0)",
     ["TST-M6-JOB-MEMORY"], "SECURITY: an image's read buffer is not charged, so launches take up to 4 MiB of the kernel's heap each outside every quota"),
    ("M470", "kernel/src/loader/mod.rs",
     "    image\n        .try_reserve_exact(size)\n        .map_err(|_| ImageError::NoMemory)?;\n",
     "",
     ["TST-M6-JOB-MEMORY"], "SECURITY: an image's read buffer is taken infallibly again, so a heap with no room for it stops the kernel on a launch"),
    # M471 to M477 (WP-177, RSK-051): the mapping region's 2 MiB slots are used again, the page tables
    # a mapping emptied are freed, and the region's tables are charged to the space's job; killed by
    # TST-M6-JOB-MEMORY (its `map|` line, checked after every other check of the case).
    ("M471", "kernel/src/mm/addrspace.rs",
     "        self.mark(s, k, false);\n",
     "",
     ["TST-M6-JOB-MEMORY"], "SECURITY: an unmapped VMO's slots are never free again, so mapping and unmapping wears out the region (512 maps) and a client leaves the compositor unable to map"),
    ("M472", "kernel/src/mm/addrspace.rs",
     "        self.free_tables(m.virt, k);\n",
     "",
     ["TST-M6-JOB-MEMORY"], "SECURITY: an unmapped VMO's page tables stay while their charge goes, so a process keeps page tables outside its job's quota"),
    ("M473", "kernel/src/mm/addrspace.rs",
     "        let tables = job.charge(k as u64).ok_or(AsError::Quota)?;\n",
     "        let tables = job.charge(0).ok_or(AsError::Quota)?;\n",
     ["TST-M6-JOB-MEMORY"], "SECURITY: a mapping's page tables are charged to no one, so a job at its quota still maps and its tables sit outside the quota"),
    ("M474", "kernel/src/mm/addrspace.rs",
     "            .map_or_else(job::root, |c| c.job().clone())\n",
     "            .map_or_else(job::root, |_| job::root())\n",
     ["TST-M6-JOB-MEMORY"], "SECURITY: every space's tables are charged to the root, counted and never refused, so an application's tables escape its job"),
    ("M475", "kernel/src/mm/addrspace.rs",
     "(s..s + k).all(|i| !self.used(i))",
     "(s..s + k).all(|_| true)",
     ["TST-M6-JOB-MEMORY"], "SECURITY: the first slot is always taken, so two live mappings of one process overlap (map_4k writes over a present leaf, the bitmap is the only guard)"),
    ("M476", "kernel/src/mm/addrspace.rs",
     "        let upper = self.space.missing_upper(virt);\n",
     "        let upper = 0u64;\n",
     ["TST-M6-JOB-MEMORY"], "the mapping region's page directory is not charged, one frame per process outside its job's quota"),
    ("M477", "kernel/src/mm/addrspace.rs",
     "        self.upper.clear();\n",
     "        core::mem::forget(core::mem::take(&mut self.upper));\n",
     ["TST-M6-JOB-MEMORY"], "the charge of the region's page directory never comes back to the job when the space goes"),
    # M478 and M479 (WP-177's review round): a mapping wider than one slot (k >= 2), read by the map
    # line's wide step (513 pages beside a 1 MiB VMO).
    ("M478", "kernel/src/mm/addrspace.rs",
     "        let tables = job.charge(k as u64).ok_or(AsError::Quota)?;\n",
     "        let tables = job.charge(1).ok_or(AsError::Quota)?;\n",
     ["TST-M6-JOB-MEMORY"], "SECURITY: a mapping wider than one slot charges one page table, so its others sit outside the job's quota"),
    ("M479", "kernel/src/mm/addrspace.rs",
     "        self.free_tables(m.virt, k);\n",
     "        self.free_tables(m.virt, 1);\n",
     ["TST-M6-JOB-MEMORY"], "SECURITY: an unmapped wide mapping frees its first page table only, the others stay while their charge goes"),
    # M490 and M491 (WP-177's review round): killed in the engineer's scratch runs, registered with ids after WP-178's.
    ("M490", "kernel/src/mm/addrspace.rs",
     "    pages.div_ceil(SLOT / PAGE_4K) as usize\n",
     "    (pages - pages + 1) as usize\n",
     ["TST-M6-JOB-MEMORY"], "SECURITY: every mapping takes one slot, so a mapping wider than 2 MiB overlaps the next one and two live mappings share pages"),
    ("M491", "kernel/src/mm/addrspace.rs",
     "(s..s + k).all(|i| !self.used(i))",
     "(s..s + 1).all(|i| !self.used(i))",
     ["TST-M6-JOB-MEMORY"], "SECURITY: the free run is checked on its first slot alone, so a wide mapping is placed over a live one"),
    # M341 (WP-158's review round): the cleanup goes through every store.
    ("M341", "user/apps/configd/src/main.rs",
     "        for st in self.stores.iter_mut() {\n            for s in 0..MAX_SUBS {\n",
     "        for st in self.stores.iter_mut().take(1) {\n            for s in 0..MAX_SUBS {\n",
     ["TST-M4-CONFIG-SUBS"], "SECURITY: a client that has gone keeps its subscriptions in every store but the first"),
    # M305..M308 (WP-152's follow-up, verify run 44218469147): the Toolchain step's fallback mirror and
    # the runner mirror's budget, in mutants.yml where each anchor is once (verify.yml repeats the
    # step in sixteen jobs: a, b and the shards under one identity check, g and merge in a short
    # form); TST-M0-003 (FallbackMirror).
    ("M305", ".github/workflows/mutants.yml",
     "sudo sed -i 's#://[a-z0-9.-]*\\.archive\\.ubuntu\\.com/#://archive.ubuntu.com/#g' ",
     "sudo sed -i 's#http://azure\\.archive\\.ubuntu\\.com/#http://archive.ubuntu.com/#' ",
     ["TST-M0-003"], "the fallback rewrites the Azure mirror alone: on the EC2 runners it changes nothing and retries the same slow mirror"),
    ("M306", ".github/workflows/mutants.yml", "/etc/apt/sources.list.d/ubuntu.sources 2>/dev/null || true", "2>/dev/null || true",
     ["TST-M0-003"], "the fallback's rewrite edits apt-mirrors.txt alone, so a mirror named in ubuntu.sources stays"),
    ("M307", ".github/workflows/mutants.yml", "if ! retry 100 sudo", "if ! retry 300 sudo",
     ["TST-M0-003"], "the runner's mirror gets 300 s tries again: the fallback starts after the step's cap is half gone"),
    ("M308", ".github/workflows/mutants.yml",
     "retry 300 sudo DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::Retries=3 -o Acquire::http::Timeout=60 install --download-only",
     "retry 100 sudo DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::Retries=3 -o Acquire::http::Timeout=60 install --download-only",
     ["TST-M0-003"], "the fallback's fetch gets 100 s tries: a slow download from archive.ubuntu.com dies before it ends"),
    # M563..M566 (WP-166, first part; mutants run 45158893604 and the cut jobs of 2026-11-19 and
    # 2026-11-23): the index update's second source, the step's own deadline inside its cap and its
    # named failure, in mutants.yml where each anchor is once; TST-M0-003 (ToolchainScript, which
    # runs the step's text on a simulated clock) kills them.
    ("M563", ".github/workflows/mutants.yml",
     "if ! retry 100 sudo DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::Retries=3 -o Acquire::http::Timeout=60 update -qq || ! retry 100 sudo",
     "retry 100 sudo DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::Retries=3 -o Acquire::http::Timeout=60 update -qq\n          if ! retry 100 sudo",
     ["TST-M0-003"], "the index update has no second source again: when the runner's mirror fails it twice the step ends exit 1 with archive.ubuntu.com never tried"),
    ("M564", ".github/workflows/mutants.yml", "end=$((SECONDS + 840))", "end=$((SECONDS + 3600))",
     ["TST-M0-003"], "the step's deadline lies past its 15-min cap: a slow day's tries run on until the cap cuts the step, which then says nothing of its own"),
    ("M565", ".github/workflows/mutants.yml",
     " || { echo \"::error title=Toolchain::the package index: apt-get update failed twice on archive.ubuntu.com after the runner's mirror failed\"; exit 1; }",
     "",
     ["TST-M0-003"], "when both sources fail the index update the step ends by a retry warning, never naming the index"),
    ("M566", ".github/workflows/mutants.yml", '[ "$t" -le $((end - s)) ] || t=$((end - s)); ', "",
     ["TST-M0-003"], "a try keeps its own limit whatever remains of the deadline, so the last tries outlast the cap"),
    # M567..M570 (WP-166, after the red team and the audit of 2026-11-28): the deadline inside the
    # bound the step's comment states, the kill of a child that ignores TERM, the `ran out` ::error
    # as the step's last words, and a non-time failure's own ::error; ToolchainScript kills them.
    ("M567", ".github/workflows/mutants.yml", "end=$((SECONDS + 840))\n          retry()", "end=$((SECONDS + 889))\n          retry()",
     ["TST-M0-003"], "the deadline 889 s: the step still ends inside the cap but past the 860 s its comment states, its margin gone"),
    ("M568", ".github/workflows/mutants.yml", 'timeout -k 10 "$t" "$@"', 'timeout "$t" "$@"',
     ["TST-M0-003"], "no kill delay: a child that ignores TERM holds its try until the 15-min cap cuts the step"),
    ("M569", ".github/workflows/mutants.yml", '(cap 900 s): $*"; exit 1; }', '(cap 900 s): $*"; return 1; }',
     ["TST-M0-003"], "the spent deadline returns to the caller, whose own ::error (the index, a failed call) then names the wrong cause"),
    ("M570", ".github/workflows/mutants.yml", ' || { echo "::error title=Toolchain::failed twice: apt-get install -y"; exit 1; }', "",
     ["TST-M0-003"], "an install that fails twice ends the step by a retry warning, never by an ::error naming the install"),
    # M576 (WP-166, the senior review of 2026-11-28, S2): a deadline shorter than the step needs on
    # a slow day that fits 840 s; ToolchainScript's slow-day case kills it.
    ("M576", ".github/workflows/mutants.yml", "end=$((SECONDS + 840))\n          retry()", "end=$((SECONDS + 600))\n          retry()",
     ["TST-M0-003"], "the deadline 600 s: a slow day that fits 840 s (the mirror's fetch cut twice, the archive's fetch and the install 300 s each) is cut in the install and ends exit 1"),
    # M571, M572 (WP-182, DEC-043 option A): validate-records --gate keeps the STALE_WARN_TESTS
    # exemption (M571, TST-M0-001 kills it), and verify's strict step claims again that nothing may
    # be stale while the four older gates pass it stale (M572, TST-M0-003 kills it).
    ("M571", "tools/project.py",
     '        if stale_is_error(pb, verdict, run, p):\n            pb.err(where, msg)\n        else:\n            pb.warn(where, msg)\n            pb.stale.append(rel)',
     '        if stale_is_error(pb, verdict, run, p) and verdict.get("test_id") not in pb.warn_only_tests:\n            pb.err(where, msg)\n        else:\n            pb.warn(where, msg)\n            pb.stale.append(rel)',
     ["TST-M0-001"], "SECURITY: the stage gate's and the release candidate's check accepts a stale verdict of TST-M2-MUTANTS to TST-M5-MUTANTS as a warning, so a gate passes on mandatory evidence its inputs no longer match"),
    ("M572", ".github/workflows/verify.yml",
     "validate-records --strict (after fresh evidence; the four older mutation gates of STALE_WARN_TESTS may stay stale as warnings; --gate, the stage gate's check, exempts none of them)",
     "validate-records --strict (after fresh evidence, nothing may be stale)",
     ["TST-M0-003"], "verify's strict step claims again that nothing may be stale while it lets the four older mutation gates through stale"),
    # M573 (WP-182 red team): the project-state check reads the parameter strict again, so --gate
    # alone is weaker than --strict; TST-M0-001 kills it.
    ("M573", "tools/project.py",
     '(pb.err if pb.strict else pb.warn)("project-state", msg + " (checkpoint pending)")',
     '(pb.err if strict else pb.warn)("project-state", msg + " (checkpoint pending)")',
     ["TST-M0-001"], "SECURITY: under --gate alone a project-state file that contradicts the records (another next step, other waiting decisions) is a warning, so the stage gate's check passes what --strict refuses"),
    # M574, M575 (WP-182 red team, round 2): --gate alone weaker than --strict in the oracle check
    # (the parameter strict read again) and in the provenance check (gate exempted); TST-M0-001.
    ("M574", "tools/project.py",
     'if pb.strict and v and t["verdict"] == "PASS" and v.get("oracle") != t["oracle"]:',
     'if strict and v and t["verdict"] == "PASS" and v.get("oracle") != t["oracle"]:',
     ["TST-M0-001"], "SECURITY: under --gate alone a PASS whose oracle changed since its run stands, so the stage gate's check passes what --strict refuses"),
    ("M575", "tools/project.py",
     "            if pb.strict:\n                pb.err(where, msg)",
     "            if pb.strict and not pb.gate:\n                pb.err(where, msg)",
     ["TST-M0-001"], "SECURITY: under --gate alone a 1.1.0 PASS not adopted through the checked import is a warning, so the stage gate's check accepts evidence of unverified provenance"),
    # M577..M581 (WP-184, first part; the red team's experiments of 2026-11-28): the validator
    # checks the completeness of the verdicts and the form of the evidence; TST-M0-001 kills each.
    ("M577", "tools/project.py",
     '(pb.err if pb.strict else pb.warn)(w, f"verified_in_scope but test {t} verdict is {tv}")',
     'None',
     ["TST-M0-001"], "SECURITY: a verified_in_scope requirement names a NOT_RUN test (dropped from its done item's test_ids) and the gate passes it (b1)"),
    ("M578", "tools/project.py",
     '(pb.err if pb.strict else pb.warn)(w, f"verdict {t[\'verdict\']} but it names {q}, which is verified_in_scope")',
     'None',
     ["TST-M0-001"], "SECURITY: a NOT_RUN test names a verified_in_scope requirement that no longer names it and the gate passes it (b2)"),
    ("M579", "tools/project.py",
     '        for r in recs.get("requirements", []):\n            if r["stage"] != s["id"]:',
     '        for r in []:\n            if r["stage"] != s["id"]:',
     ["TST-M0-001"], "SECURITY: a passed stage stands while a test of one of its requirements is NOT_RUN (i)"),
    ("M580", "tools/project.py",
     '        for e in s.get("gate_evidence_refs") or []:',
     '        for e in []:',
     ["TST-M0-001"], "SECURITY: a passed stage's gate_evidence_refs may name a path that does not exist or a run that is not a PASS (i2)"),
    ("M581", "tools/project.py",
     '        if pb.gate:\n            pb.err(where, f"evidence {rel} is a file, not a run directory")',
     '        if False:\n            pb.err(where, f"evidence {rel} is a file, not a run directory")',
     ["TST-M0-001"], "SECURITY: under --gate a plain file cited as evidence counts as a run, with no verdict, test id or digests checked (d)"),
    # M582 (WP-184, the red team's regression): b1 an error in the plain mode again, so verify's
    # committed-state step refuses a new test committed NOT_RUN under a verified requirement
    # before any suite can run it; TST-M0-001 kills it.
    ("M582", "tools/project.py",
     '(pb.err if pb.strict else pb.warn)(w, f"verified_in_scope but test',
     'pb.err(w, f"verified_in_scope but test',
     ["TST-M0-001"], "b1 an error in the plain mode: a new NOT_RUN test of a verified requirement fails verify's committed-state step before its first run"),
    # M583..M590 (WP-185, second part of WP-184): under --gate the provenance and the freshness of
    # the evidence and where the state file stands; TST-M0-001 kills each.
    ("M583", "tools/project.py",
     '        if pb.gate:\n            pb.err(where, f"evidence {rel}: a 1.0.0 run without import.json',
     '        if False:\n            pb.err(where, f"evidence {rel}: a 1.0.0 run without import.json',
     ["TST-M0-001"], "SECURITY: under --gate a cited run of schema 1.0.0 with no import.json passes, so the stage gate accepts evidence whose provenance cannot be checked (c)"),
    ("M584", "tools/project.py",
     '    if pb.gate:\n        newest, unordered = newest_runs()',
     '    if False:\n        newest, unordered = newest_runs()',
     ["TST-M0-001"], "SECURITY: under --gate a test citing an older PASS beside a newer FAIL run of itself passes (e)"),
    ("M585", "tools/project.py",
     '            if y and run_newer(y[0], Path(x).name):',
     '            if y and run_newer(Path(x).name, y[0]):',
     ["TST-M0-001"], "SECURITY: the newer-run comparison turned around: a newer FAIL run beside a cited PASS passes the gate (e)"),
    ("M586", "tools/project.py",
     '        if pb.gate:\n            check_state_revision(',
     '        if False:\n            check_state_revision(',
     ["TST-M0-001"], "SECURITY: under --gate a state file whose revision is behind HEAD by a code change passes (f)"),
    ("M587", "tools/project.py",
     '    if path in STATE_FILE_MAY_MOVE or path == AUTOMATION_LOG:\n        return True',
     '    if True:\n        return True',
     ["TST-M0-001"], "SECURITY: the state file's allow-list widened to any path: a code change after the checkpoint passes the gate (f)"),
    ("M588", "tools/project.py",
     '        pb.err(w, f"source_revision {str(src)[:8]} is not a commit this repository holds',
     '        return\n        pb.err(w, f"source_revision {str(src)[:8]} is not a commit this repository holds',
     ["TST-M0-001"], "SECURITY: a source_revision git does not know (a shallow clone) passes the gate instead of failing closed (f)"),
    ("M589", "tools/project.py",
     '            if pb.gate and v and gate_test is not None and os.path.normpath(e) not in map(os.path.normpath, gate_test["evidence_refs"]):',
     '            if False:',
     ["TST-M0-001"], "SECURITY: a passed stage's gate ref that its test no longer cites (a re-run moved it) passes the gate (i2b)"),
    ("M590", "tools/project.py",
     '            if pb.gate and v and gate_test is None:',
     '            if False:',
     ["TST-M0-001"], "SECURITY: a passed stage's gate ref that is a run of a test the records do not hold passes the gate (j)"),
    # M591..M598 (WP-185, after the red team of 2026-11-28): survivors of the first cases and the
    # checks the corrections added; TST-M0-001 kills each.
    ("M591", "tools/project.py",
     'x = max(ordered, key=lambda e: Path(e).name)',
     'x = min(ordered, key=lambda e: Path(e).name)',
     ["TST-M0-001"], "SECURITY: a test citing two runs of itself is compared by its oldest, so a test's own newer cited run reads as a newer run and an uncited newer one is named against the wrong ref (e)"),
    ("M592", "tools/project.py",
     '["git", "diff", "--name-only", "--no-renames", "-z", src, "HEAD"]',
     '["git", "diff", "--name-only", "-z", src, "HEAD"]',
     ["TST-M0-001"], "SECURITY: a commit renaming a code path into evidence/ after the checkpoint passes the gate: the diff names the new path alone (f)"),
    ("M593", "tools/project.py",
     'known = bool(re.fullmatch(r"[0-9a-f]{7,64}", src or "")) and ok(',
     'known = bool(src) and ok(',
     ["TST-M0-001"], "SECURITY: a state file whose source_revision is HEAD or a branch name passes the gate: the name moves with the tree it is to vouch for (f)"),
    ("M594", "tools/project.py",
     'parts[0] == "evidence" and bool(RUN_DIR_RE',
     'parts[0].startswith("evidence") and bool(RUN_DIR_RE',
     ["TST-M0-001"], "SECURITY: a top-level directory whose name starts with evidence (evidencex/<run>/a.txt) passes the gate as a new run directory (f; WP-194 round 2: under the new anchor only that path kills it)"),
    ("M595", "tools/project.py",
     '        for name in unordered:',
     '        for name in []:',
     ["TST-M0-001"], "SECURITY: a newer run directory whose verdict.json is missing or unreadable is skipped, so a cited older PASS passes the gate (e)"),
    ("M596", "tools/project.py",
     '["git", "status", "--porcelain", "-z", "--no-renames", "--untracked-files=all"]',
     '["git", "status", "--porcelain", "-z", "--untracked-files=all"]',
     ["TST-M0-001"], "SECURITY: a staged rename of a code path into evidence/ is read by its new path alone and passes the gate (f)"),
    ("M597", "tools/project.py",
     '    if path in STATE_FILE_MAY_MOVE or path == AUTOMATION_LOG:',
     '    if (path.startswith("docs/") and path.count("/") == 1 and path.endswith(".json")) or path == AUTOMATION_LOG:',
     ["TST-M0-001"], "SECURITY: any docs/*.json (docs/history-rebase-map.json, a new json) changed after the checkpoint passes the gate as a record file (f)"),
    ("M598", "tools/project.py",
     '    changed = changed_in_tree()',
     '    changed = dirty_paths(limit=10 ** 9)',
     ["TST-M0-001"], "SECURITY: the working tree read through dirty_paths: a staged rename into evidence/ and an uncommitted change under state/ pass the gate (f)"),
    # M599..M606 (WP-185, the red team's second round, 2026-11-28); TST-M0-001 kills each.
    ("M599", "tools/project.py",
     '    if r.returncode != 0:\n        return None\n    return sorted(e[3:]',
     '    if False:\n        return None\n    return sorted(e[3:]',
     ["TST-M0-001"], "SECURITY: a failing git status (a corrupt index) reads as a clean tree and the gate passes (f)"),
    ("M600", "tools/project.py",
     'RUN_DIR_RE = re.compile(r"[0-9]{8}T[0-9]{6}Z-[0-9a-z]{1,8}-[0-9]{3}(-[a-z])?")',
     'RUN_DIR_RE = re.compile(r"[0-9]{8}T[0-9]{6}Z-[0-9a-z]{1,8}-[0-9]{3}")',
     ["TST-M0-001"], "SECURITY: a newer run named with a job slot (-001-a) is not seen, so a cited older PASS passes the gate (e)"),
    ("M601", "tools/project.py",
     '        if not isinstance(tid, str):\n            unordered.append(d.name); continue\n',
     '',
     ["TST-M0-001"], "SECURITY: a newer run whose verdict.json names no test is skipped, so a cited older PASS passes the gate (e)"),
    ("M602", "tools/project.py",
     '        if not RUN_DIR_RE.fullmatch(d.name):\n            continue',
     '        if not (d.is_dir() and RUN_DIR_RE.fullmatch(d.name)):\n            continue',
     ["TST-M0-001"], "SECURITY: a plain file of a run's name under evidence/ is skipped where the gate cannot read it as a run (e)"),
    ("M603", "tools/project.py",
     '"--no-renames", "--untracked-files=all"], cwd=ROOT,',
     '"--no-renames"], cwd=ROOT,',
     ["TST-M0-001"], "a new file in a new untracked directory is named by its directory alone: the gate still refuses, its line names the directory, not the file (f; not SECURITY)"),
    ("M604", "tools/project.py",
     '                if RUN_DIR_RE.fullmatch(Path(e).name):\n                    ordered.append(e)',
     '                if True:\n                    ordered.append(e)',
     ["TST-M0-001"], "SECURITY: a cited ref named outside the run id's form (evidence/zz-manual) is taken as the newest and hides a newer FAIL run (e)"),
    ("M605", "tools/project.py",
     '    elif pb.gate:\n        # WP-185: with no state file',
     '    elif False:\n        # WP-185: with no state file',
     ["TST-M0-001"], "SECURITY: with docs/project-state.json deleted the state-file check is off and the gate passes (f)"),
    ("M606", "tools/project.py",
     'os.path.normpath(e) not in map(os.path.normpath, gate_test["evidence_refs"])',
     'e not in gate_test["evidence_refs"]',
     ["TST-M0-001"], "a gate ref written with a trailing slash is refused as a ref its test no longer cites: a false refusal, nothing passes that should not (i2b; not SECURITY)"),
    # M607 (WP-185, the red team's third round): git diff's failure ignored (HEAD's tree object
    # lost: the diff names nothing and the gate would stand on it); TST-M0-001 kills it.
    ("M607", "tools/project.py",
     '    if r.returncode != 0:\n        pb.err(w, "git diff failed: the gate fails closed")',
     '    if False:\n        pb.err(w, "git diff failed: the gate fails closed")',
     ["TST-M0-001"], "SECURITY: a failing git diff (HEAD's tree object lost) reads as no change since the checkpoint (f)"),
    # M608 (WP-187): the generator's run.json version narrowed back to 1.0.0, the drift WP-65 left
    # (docs/schemas edited alone); TST-M0-001's test_schemas_gen_matches_docs_schemas kills it.
    ("M608", "tools/schemas_gen.py",
     'RUN_SV = {"type": "string", "pattern": "^1\\\\.(0|1)\\\\.0$"}',
     'RUN_SV = {"type": "string", "pattern": "^1\\\\.0\\\\.0$"}',
     ["TST-M0-001"], "the generator no longer produces docs/schemas: regenerating would refuse every 1.1.0 run.json, a false refusal; the validator reads docs/schemas, so nothing passes that should not (not SECURITY)"),
    # M609..M612 (WP-188, the red team of WP-181): the monitor allow-list (tools/project.py
    # monitor_refusals, MONITOR_LINE_FORMS); TST-M5-LAB-TOOL's MonitorAllowList kills each.
    ("M609", "tools/project.py",
     "                if form is None or not re.fullmatch(form, line):",
     "                if form is None or not re.match(form, line):",
     ["TST-M5-LAB-TOOL"], "SECURITY: a monitor line is matched by its prefix: `sendkey a\\ndrive_add ...` sends a second command to the host's QEMU"),
    ("M610", "tools/project.py",
     '    for where, h in [("case", case)] + [(f"phase {i + 1}", ph) for i, ph in enumerate(phases)]:',
     '    for where, h in [("case", case)]:',
     ["TST-M5-LAB-TOOL"], "SECURITY: the phases' monitors (13 committed) are never checked: a phase-level drive_add reaches QEMU"),
    ("M611", "tools/project.py",
     '    "screendump": r"screendump \\$\\{SCREEN(?::[A-Za-z0-9_-]+)?\\}",',
     '    "screendump": r"screendump \\S+",',
     ["TST-M5-LAB-TOOL"], "SECURITY: a screendump's argument is unchecked: QEMU writes the screen to any host path (`screendump /tmp/x`, `${SCREEN:../x}`)"),
    ("M612", "tools/project.py",
     '    refused = monitor_refusals(suite_case or t["boot_oracle"])',
     '    refused = []',
     ["TST-M5-LAB-TOOL"], "SECURITY: cmd_boot no longer asks the allow-list: every monitor line of every case goes to QEMU"),
    # M613..M621 (WP-188, the red team's second attack on the allow-list): each a sabotage that
    # survived the first cases; TST-M5-LAB-TOOL's MonitorAllowList kills each. SECURITY where a
    # line off the list would pass the check and reach QEMU; M613, M620 and M621 let a malformed
    # case pass the check only to crash cmd_boot later, so no line is sent: not SECURITY.
    ("M613", "tools/project.py",
     '            out.append(f"{where}: monitor is not a step object"); continue',
     '            continue',
     ["TST-M5-LAB-TOOL"], "a monitor that is not a step object passes the check and crashes the monitor driver after QEMU started (not SECURITY: no line is sent)"),
    ("M614", "tools/project.py",
     '                out.append(f"{where}: a step without a commands list"); continue',
     '                continue',
     ["TST-M5-LAB-TOOL"], "SECURITY: a step's commands given as a string pass unchecked and go to the monitor letter by letter"),
    ("M615", "tools/project.py",
     '    refused = monitor_refusals(suite_case or t["boot_oracle"])',
     '    refused = monitor_refusals(suite_case or {})',
     ["TST-M5-LAB-TOOL"], "SECURITY: a plain boot's boot_oracle monitor is never checked: its lines go to QEMU whatever they are"),
    ("M616", "tools/project.py",
     '    "key-down": r"key-down ret",',
     '    "key-down": r"key-down \\S+",',
     ["TST-M5-LAB-TOOL"], "SECURITY: any word after key-down passes, where the committed cases hold `ret` alone"),
    ("M617", "tools/project.py",
     '    "mouse_move": r"mouse_move -?[0-9]{1,4} -?[0-9]{1,4}",',
     '    "mouse_move": r"mouse_move -?[0-9]+ -?[0-9]+",',
     ["TST-M5-LAB-TOOL"], "SECURITY: a mouse move of any size passes, where the committed cases move at most four digits"),
    ("M618", "tools/project.py",
     '    "sendkey": r"sendkey [a-z0-9]+(?:-[a-z0-9]+)*",',
     '    "sendkey": r"sendkey [a-z0-9]+(?:-[a-z0-9]+)*(?: [0-9]+)?",',
     ["TST-M5-LAB-TOOL"], "SECURITY: a sendkey with a hold time passes, a form no committed case uses"),
    ("M619", "tools/project.py",
     '    "screendump": r"screendump \\$\\{SCREEN(?::[A-Za-z0-9_-]+)?\\}",',
     '    "screendump": r"screendump \\$\\{SCREEN(?::[A-Za-z0-9_.-]+)?\\}",',
     ["TST-M5-LAB-TOOL"], "SECURITY: a screen tag with a dot passes; screen_paths leaves it unresolved and QEMU writes a file of that literal name outside the run's directory"),
    ("M620", "tools/project.py",
     '                if form is None or not re.fullmatch(form, line):',
     '                if isinstance(line, str) and (form is None or not re.fullmatch(form, line)):',
     ["TST-M5-LAB-TOOL"], "a monitor line that is not a string passes the check and crashes the monitor driver after QEMU started (not SECURITY: no line is sent)"),
    ("M621", "tools/project.py",
     '        return ["phases is not a list"]',
     '        phases = []',
     ["TST-M5-LAB-TOOL"], "a case whose phases are not a list passes the check and crashes cmd_boot after the image is prepared (not SECURITY: no line is sent)"),
    # M622..M628 (WP-186): the CI jobs record a work item naming no test may cite under --gate
    # (tools/project.py ci_jobs_refusal, CI_JOBS_RE); TST-M0-001 kills each. One per condition
    # dropped (M622-M626), the path matched by a search (M627), the flag passed by the stage caller (M628).
    ("M622", "tools/project.py",
     '                v = check_evidence_dir(e, pb, w, ci_jobs=not wi["test_ids"])',
     '                v = check_evidence_dir(e, pb, w, ci_jobs=True)',
     ["TST-M0-001"], "SECURITY: a done item naming a test passes the gate on a CI jobs record, which carries no test id, verdict or digests"),
    ("M623", "tools/project.py",
     '        jobs_run = CI_JOBS_RE.fullmatch(rel) if ci_jobs else None',
     '        jobs_run = re.fullmatch(r".*/([^/]+)/[^/]+", rel) if ci_jobs else None',
     ["TST-M0-001"], "SECURITY: any file beside a run.json naming its directory passes as a CI jobs record (evidence/x/1/jobs.json, evidence/ci/abc/jobs.json)"),
    ("M624", "tools/project.py",
     '    if jobs["conclusion"] != "success":\n        return f"conclusion is {jobs[\'conclusion\']!r}"',
     '    if False:\n        return f"conclusion is {jobs[\'conclusion\']!r}"',
     ["TST-M0-001"], "SECURITY: a CI jobs record whose conclusion is failure passes the gate"),
    ("M625", "tools/project.py",
     '        if c not in ("success", "skipped"):',
     '        if False:',
     ["TST-M0-001"], "SECURITY: a CI jobs record with a failed step (or a step that is no object) passes the gate"),
    ("M626", "tools/project.py",
     '    run, why = json_object_or_reason(p.parent / "run.json")\n    if why:\n        return why\n    rid = run.get("id")',
     '    run, why = {"id": int(run_id), "conclusion": "success"}, None\n    if why:\n        return why\n    rid = run.get("id")',
     ["TST-M0-001"], "SECURITY: the run.json beside a CI jobs record is never read: missing, of another run or failed, it passes the gate"),
    ("M627", "tools/project.py",
     '        jobs_run = CI_JOBS_RE.fullmatch(rel) if ci_jobs else None',
     '        jobs_run = CI_JOBS_RE.search(rel) if ci_jobs else None',
     ["TST-M0-001"], "SECURITY: the path is matched by a search: evidence/ci/2/jobs.json.bak passes as a CI jobs record"),
    ("M628", "tools/project.py",
     '            v = checked[e] if e in checked else check_evidence_dir(e, pb, w)',
     '            v = checked[e] if e in checked else check_evidence_dir(e, pb, w, ci_jobs=True)',
     ["TST-M0-001"], "SECURITY: a passed stage's gate_evidence_refs may cite a CI jobs record"),
    # M629..M642 (WP-186, second round after the red team and two audits): each tightening of the
    # CI jobs record undone; TST-M0-001 kills each. M629 alone is not SECURITY (the read crashes).
    ("M629", "tools/project.py",
     '    except OSError:\n        return None, f"{path.name} unreadable"',
     '    except NotImplementedError:\n        return None, f"{path.name} unreadable"',
     ["TST-M0-001"], "an unreadable jobs.json or run.json crashes validate-records instead of an ERROR line (not SECURITY: nothing passes)"),
    ("M630", "tools/project.py",
     'CI_JOBS_RE = re.compile(r"evidence/ci/([0-9]+)/jobs\\.json")',
     'CI_JOBS_RE = re.compile(r"evidence/ci/(\\d+)/jobs\\.json")',
     ["TST-M0-001"], "SECURITY: Arabic-Indic digits name a run: evidence/ci/\u0661\u0662/jobs.json is a CI jobs record"),
    ("M631", "tools/project.py",
     '    if p.parent.is_symlink():\n        return "run directory is a symbolic link"',
     '    if False:\n        return "run directory is a symbolic link"',
     ["TST-M0-001"], "SECURITY: a run directory that is a symbolic link to another directory's record passes the gate"),
    ("M632", "tools/project.py",
     '    if p.is_symlink():\n        return "jobs.json is a symbolic link"',
     '    if False:\n        return "jobs.json is a symbolic link"',
     ["TST-M0-001"], "SECURITY: a jobs.json that is a symbolic link to another record passes the gate"),
    ("M633", "tools/project.py",
     '    if (p.parent / "run.json").is_symlink():',
     '    if False:',
     ["TST-M0-001"], "SECURITY: a run.json that is a symbolic link to another run's passes the gate"),
    ("M634", "tools/project.py",
     '    if jobs["conclusion"] != "success":',
     '    if jobs["conclusion"] == "failure":',
     ["TST-M0-001"], "SECURITY: a CI jobs record whose conclusion is cancelled, neutral or null passes the gate"),
    ("M635", "tools/project.py",
     '    if not isinstance(jobs["name"], str) or not jobs["name"]:',
     '    if False:',
     ["TST-M0-001"], "SECURITY: a CI jobs record whose name is null or empty passes the gate"),
    ("M636", "tools/project.py",
     '        if c not in ("success", "skipped"):',
     '        if c == "failure" or c is None:',
     ["TST-M0-001"], "SECURITY: a CI jobs record with a cancelled or timed_out step passes the gate"),
    ("M637", "tools/project.py",
     '    if not any(step["conclusion"] == "success" for step in steps):',
     '    if False:',
     ["TST-M0-001"], "SECURITY: a CI jobs record whose every step was skipped passes the gate"),
    ("M638", "tools/project.py",
     '    if type(rid) is not int:',
     '    if False:',
     ["TST-M0-001"], "SECURITY: a run.json whose id is the string of its path's digits passes the gate"),
    ("M639", "tools/project.py",
     '    if str(rid) != run_id:',
     '    if str(rid) != run_id.lstrip("0"):',
     ["TST-M0-001"], "SECURITY: evidence/ci/007/jobs.json passes the gate beside a run.json whose id is 7"),
    ("M640", "tools/project.py",
     '            v = check_evidence_dir(e, pb, w, expect_test_id=t["id"])',
     '            v = check_evidence_dir(e, pb, w, expect_test_id=t["id"], ci_jobs=True)',
     ["TST-M0-001"], "SECURITY: a test's evidence_refs may cite a CI jobs record"),
    ("M641", "tools/project.py",
     '        for e in r["evidence_refs"]:\n            check_evidence_dir(e, pb, w)',
     '        for e in r["evidence_refs"]:\n            check_evidence_dir(e, pb, w, ci_jobs=True)',
     ["TST-M0-001"], "SECURITY: a requirement's evidence_refs may cite a CI jobs record"),
    ("M642", "tools/project.py",
     '            why = ci_jobs_refusal(ROOT / rel, jobs_run.group(1))',
     '            why = ci_jobs_refusal(p, jobs_run.group(1))',
     ["TST-M0-001"], "SECURITY: the record is checked at its resolved path: every symbolic link is followed and run.json is read beside the link's target"),
    # M643..M649 (WP-189): a registered application's image at its entry's elf= path alone and the
    # build record that names every file put on the volume and every entry's image by its bytes.
    ("M643", "tools/project.py",
     '            if elf.stem in named:\n                cmd += ["--add", f"{named[elf.stem]}={elf}"]\n            elif len(elf.stem) <= 8:',
     '            if elf.stem in named:\n                cmd += ["--add", f"{named[elf.stem]}={elf}"]\n            if len(elf.stem) <= 8:',
     ["TST-M5-LAB-TOOL"], "SECURITY: a registered application's image is also placed at /SYSTEM/<STEM>.ELF, a second copy a substituted verdict would leave on the volume"),
    ("M644", "tools/project.py",
     '"image_sha256": got["sha256"] if got else None,',
     '"image_sha256": sha256_file(out / "apps" / f"{image.rsplit(\'/\', 1)[1][:-4].lower()}.elf") if got else None,',
     ["TST-M5-LAB-TOOL"], "SECURITY: the record's image digest is the build output's, not the bytes placed, so an override's image passes as the crate's"),
    ("M645", "tools/project.py",
     '    for i, x in enumerate(cmd):\n        if x == "--add":',
     '    for i, x in enumerate(cmd[:-2]):\n        if x == "--add":',
     ["TST-M5-LAB-TOOL"], "SECURITY: the record leaves out the last file put on the volume"),
    ("M646", "tools/project.py",
     '"entry_path": entry_path, "entry_sha256": placed[entry_path]["sha256"],',
     '"entry_path": entry_path, "entry_sha256": sha256_file(next((ROOT / "platform" / target_name / "apps").glob(entry_path.rsplit("/", 1)[1]), ROOT / placed[entry_path]["source"])),',
     ["TST-M5-LAB-TOOL"], "SECURITY: an entry's digest is the registry file's, taken before a case's override replaced it on the volume"),
    ("M647", "tools/project.py",
     '            if got["source"] == (out / "apps" / f"{stem}.elf").relative_to(ROOT).as_posix() and (ROOT / "user" / "apps" / stem / "Cargo.toml").is_file():',
     '            if (ROOT / "user" / "apps" / stem / "Cargo.toml").is_file():',
     ["TST-M5-LAB-TOOL"], "SECURITY: the record names a crate as the source of bytes an override placed"),
    ("M648", "tools/schemas_gen.py",
     '"required": ["schema_version","target","source_revision","build_id","volume_sha256","recipe","entries"],',
     '"required": ["schema_version","target","source_revision","build_id","volume_sha256","recipe"],',
     ["TST-M0-001"], "SECURITY: the generated evidence-build schema admits a build record without its entries"),
    ("M649", "docs/schemas/evidence-build.schema.json",
     '     "crate",\n     "image_sha256",\n     "refused",\n     "duplicates"\n    ],',
     '     "crate",\n     "image_sha256",\n     "refused"\n    ],',
     ["TST-M0-001"], "SECURITY: the evidence-build schema on disk admits an entry without its duplicates"),
    # M650..M658 (WP-189, after the red team): the host reads an entry as the guest's parser does,
    # records a crate only with its Cargo.toml, refuses an entry taking a system binary, leaves no
    # stale volume or record, lists an image's duplicates and checks what the schema cannot.
    ("M650", "tools/project.py",
     'APP_ELF_RE = re.compile(r"/(SYSTEM/APPS/[A-Z0-9_]{1,8}\\.ELF)")',
     'APP_ELF_RE = re.compile(r"/(SYSTEM/APPS/[A-Z0-9_]{1,8}\\.ELF)", re.I)',
     ["TST-M5-LAB-TOOL"], "SECURITY: an elf= in lower case, which the guest refuses, registers an image on the host and moves the binary"),
    ("M651", "tools/project.py",
     '        if key in vals:\n            return None, "DUP_KEY"',
     '        if key in vals and key != "elf":\n            return None, "DUP_KEY"',
     ["TST-M5-LAB-TOOL"], "SECURITY: an entry giving elf= twice, which the guest refuses, registers an image on the host"),
    ("M652", "tools/project.py",
     '            if got["source"] == (out / "apps" / f"{stem}.elf").relative_to(ROOT).as_posix() and (ROOT / "user" / "apps" / stem / "Cargo.toml").is_file():',
     '            if got["source"] == (out / "apps" / f"{stem}.elf").relative_to(ROOT).as_posix() and (ROOT / "user" / "apps" / stem).is_dir():',
     ["TST-M5-LAB-TOOL"], "SECURITY: the record names as a crate a directory that holds no Cargo.toml"),
    ("M653", "tools/project.py",
     '                if f"SYSTEM/{stem}.ELF" in system:',
     '                if f"SYSTEM/{stem}.ELF" in system and False:',
     ["TST-M5-LAB-TOOL"], "SECURITY: an entry naming a binary the system loads takes it away from /SYSTEM/<STEM>.ELF"),
    ("M654", "tools/project.py",
     '    for rs in sorted([*(ROOT / "kernel" / "src").rglob("*.rs"), *(ROOT / "user").rglob("*.rs")]):',
     '    for rs in sorted((ROOT / "user").rglob("*.rs")):',
     ["TST-M5-LAB-TOOL"], "SECURITY: the binaries the kernel names (SVCMGR.ELF) are not among the system's, so an entry may take them"),
    ("M655", "tools/project.py",
     '        img.unlink(missing_ok=True)\n        record_path.unlink(missing_ok=True)\n',
     '        pass\n',
     ["TST-M5-LAB-TOOL"], "SECURITY: a refused preparation leaves the previous volume and its record, which then describe a run they did not make"),
    ("M656", "tools/project.py",
     '        dups = [line["volume_path"] for line in recipe if got and',
     '        dups = [line["volume_path"] for line in recipe if False and got and',
     ["TST-M5-LAB-TOOL"], "SECURITY: a second copy of a registered image on the volume is in the recipe alone, not in its entry"),
    ("M657", "tools/project.py",
     '        if line["volume_path"] in lines:\n            problems.append',
     '        if False:\n            problems.append',
     ["TST-M0-001"], "SECURITY: a build record naming one volume path twice is not refused"),
    ("M658", "tools/project.py",
     '        except BaseException:\n            img.unlink(missing_ok=True)\n            record_path.unlink(missing_ok=True)\n            raise',
     '        except BaseException:\n            raise',
     ["TST-M5-LAB-TOOL"], "SECURITY: a failed volume build leaves a partial volume behind"),
    # M659..M663 (WP-189, the red team's second round): the programs' launch paths, and what
    # check_build_record recomputes from the recipe.
    ("M659", "tools/project.py",
     '    for rs in sorted([*(ROOT / "kernel" / "src").rglob("*.rs"), *(ROOT / "user").rglob("*.rs")]):',
     '    for rs in sorted((ROOT / "kernel" / "src").rglob("*.rs")):',
     ["TST-M5-LAB-TOOL"], "SECURITY: an entry may take a binary a user program launches (ECHO.ELF, SPIN.ELF)"),
    ("M660", "tools/project.py",
     '        if APP_ENTRY_RE.fullmatch(path) and listed.count(path) != 1:',
     '        if False:',
     ["TST-M0-001"], "SECURITY: a build record with a registry entry dropped is not refused"),
    ("M661", "tools/project.py",
     '            if e["crate"] != f"user/apps/{stem}" or sources.get(e["image_path"]) != f"build/{record.get(\'target\')}/apps/{stem}.elf":',
     '            if e["crate"] != f"user/apps/{stem}":',
     ["TST-M0-001"], "SECURITY: a build record naming a crate over bytes an override placed is not refused"),
    ("M662", "tools/project.py",
     '            if sorted(e["duplicates"]) != sorted(want):',
     '            if not set(e["duplicates"]) <= set(want):',
     ["TST-M0-001"], "SECURITY: a build record with a duplicate of an image removed is not refused"),
    ("M663", "tools/project.py",
     '            write_build_record(record_path, target_name, recipe, revision, img, decided, system)  # its check refused: no volume either\n        except BaseException:\n            img.unlink(missing_ok=True)\n            record_path.unlink(missing_ok=True)\n            raise\n',
     '        except BaseException:\n            img.unlink(missing_ok=True)\n            record_path.unlink(missing_ok=True)\n            raise\n        write_build_record(record_path, target_name, recipe, revision, img, decided, system)\n',
     ["TST-M5-LAB-TOOL"], "SECURITY: a record the check refuses leaves the volume it describes behind, with no record"),
    # M664..M676 (WP-189, round 4: the auditor and the red team's third pass).
    ("M664", "tools/project.py",
     "        system = system_binaries(target_name)",
     "        system = system_binaries(target_name) if not overrides else set()",
     ["TST-M5-LAB-TOOL"], "SECURITY: an entry a case places through disk_files takes a binary the system loads (the red team's s4)"),
    ("M665", "tools/project.py",
     "        if not REVISION_RE.fullmatch(revision or \"\"):\n            raise SystemExit(f\"prepare_disk: the tree",
     "        if False:\n            raise SystemExit(f\"prepare_disk: the tree",
     ["TST-M5-LAB-TOOL"], "killed by the refusal's message text alone, since the schema refuses the record at write in any case (M666): it shows that the refusal comes before the volume is made"),
    ("M666", "tools/project.py",
     "    problems += check_build_record(record) + build_record_schema_errors(record)",
     "    problems += check_build_record(record)",
     ["TST-M5-LAB-TOOL"], "SECURITY: a record evidence-build refuses is kept with its volume"),
    ("M667", "tools/project.py",
     "        if why is None and ascii_upper(path.rsplit(\"/\", 1)[1]) != ascii_upper(vals[\"id\"]) + \".APP\":",
     "        if why is None and path.rsplit(\"/\", 1)[1].upper() != vals[\"id\"].upper() + \".APP\":",
     ["TST-M5-LAB-TOOL"], "SECURITY: a file name the guest refuses (U+017F.APP for id=s) registers an image on the host"),
    ("M668", "tools/project.py",
     "re.compile(r\"SYSTEM/([A-Z0-9_]{1,8})\\.ELF\", re.IGNORECASE | re.ASCII)",
     "re.compile(r\"SYSTEM/([A-Z0-9_]{1,8})\\.ELF\", re.ASCII)",
     ["TST-M5-LAB-TOOL"], "SECURITY: a system binary a program names in lower case (b\"/system/spin.elf\") may be taken by an entry"),
    ("M669", "tools/project.py",
     "    if path != ascii_upper(path):\n        problems.append",
     "    if False:\n        problems.append",
     ["TST-M0-001"], "SECURITY: a recipe line not in the form the build places (a lower-cased entry with its entry dropped) passes"),
    ("M670", "tools/project.py",
     "        if e[\"id\"] != ascii_lower(e[\"entry_path\"].rsplit(\"/\", 1)[1][:-4]):",
     "        if False:",
     ["TST-M0-001"], "SECURITY: an entry whose id is not its file's passes"),
    ("M671", "tools/project.py",
     "        if e[\"image_sha256\"] is not None:\n            want",
     "        if e[\"image_sha256\"] is not None and e[\"crate\"] is not None:\n            want",
     ["TST-M0-001"], "SECURITY: a duplicate removed from an entry with no crate passes (s9)"),
    ("M672", "tools/project.py",
     "        if e[\"image_sha256\"] is None and e[\"image_path\"] in lines:",
     "        if False and e[\"image_sha256\"] is None and e[\"image_path\"] in lines:",
     ["TST-M0-001"], "SECURITY: an image on the volume recorded with no digest passes (s10, the auditor's A1)"),
    ("M673", "tools/project.py",
     "        if lines.get(e[\"entry_path\"]) != e[\"entry_sha256\"]:",
     "        if e[\"entry_path\"] in lines and lines.get(e[\"entry_path\"]) != e[\"entry_sha256\"]:",
     ["TST-M0-001"], "SECURITY: an entry with no recipe line passes (s20)"),
    ("M674", "tools/project.py",
     "        if e[\"image_sha256\"] is not None and lines.get(e[\"image_path\"]) != e[\"image_sha256\"]:",
     "        if e[\"image_sha256\"] is not None and e[\"image_path\"] in lines and lines.get(e[\"image_path\"]) != e[\"image_sha256\"]:",
     ["TST-M0-001"], "SECURITY: an image digest with no recipe line passes (s21)"),
    ("M675", "tools/project.py",
     "        order += [(dst, path.read_bytes()) for dst, path in overrides if APP_ENTRY_RE.fullmatch(dst)]",
     "        order = [(dst, path.read_bytes()) for dst, path in overrides if APP_ENTRY_RE.fullmatch(dst)] + order",
     ["TST-M5-LAB-TOOL"], "SECURITY: a case's own entry is read before the registry's, so another entry is the one refused TOO_MANY (s24)"),
    ("M676", "tools/project.py",
     "    making = fresh or not img.exists()",
     "    making = fresh",
     ["TST-M5-LAB-TOOL"], "a kept preparation with no disk makes none (s12)"),
    # M677..M679 (WP-189, round 5): the tree's own revision, and plain volume paths.
    ("M677", "tools/project.py",
     "    if not top or Path(top).resolve() != Path(root).resolve():\n        return None",
     "    if not top:\n        return None",
     ["TST-M5-LAB-TOOL"], "SECURITY: a tree with no repository of its own inside another takes the outer repository's HEAD as its own: after the real begin_run (the outer HEAD too) the comparison passes and the volume is made recording it (R3, on the path cmd_boot takes)"),
    ("M678", "tools/project.py",
     "    env = {k: v for k, v in os.environ.items() if not k.startswith(\"GIT_\")}",
     "    env = dict(os.environ)",
     ["TST-M5-LAB-TOOL"], "SECURITY: GIT_DIR in the environment gives the tree the HEAD of the repository it points to: after the real begin_run (that HEAD too) the comparison passes and the record names it (R4, on the path cmd_boot takes)"),
    ("M679", "tools/project.py",
     "    if any(c in (\"\", \".\", \"..\") or c.endswith((\".\", \" \")) for c in path.split(\"/\")):",
     "    if False:",
     ["TST-M0-001"], "SECURITY: a record whose volume path is not plain (an empty, . or .. component, one ending in a dot or a space) passes"),
    # M680..M683, M687..M697 (WP-181, the admission of a case with copies at load; M684-M686 are
    # WP-200's): the refusals of copies_refusals, from the case without copies to the copies'
    # volume paths and the build record.
    ('M680', 'tools/project.py',
     '    if "copies" not in case:\n        return misplaced + [f"phase {i} names a copy',
     '    if False:\n        return misplaced + [f"phase {i} names a copy',
     ['TST-M5-LAB-TOOL'], 'an ordinary case is held to the checks of a case with copies and refused (it refuses more: no false pass)'),
    ('M681', 'tools/project.py',
     'for i, ph in items if "copy" in ph]',
     'for i, ph in items if False]',
     ['TST-M5-LAB-TOOL'], 'SECURITY: a phase naming a copy in a case without copies is not refused: the ordinary disk boots in its place'),
    ('M682', 'tools/project.py',
     '    if binary not in QEMU_BINARIES:',
     '    if not str(binary).endswith(QEMU_BINARIES):',
     ['TST-M5-LAB-TOOL'], 'SECURITY: a qemu.binary path ending in the name (/usr/bin/qemu-system-x86_64, ./qemu-system-x86_64) is taken for a case with copies'),
    ('M683', 'tools/project.py',
     '        if found and ROOT.resolve() in Path(found).resolve().parents:',
     '        if False:',
     ['TST-M5-LAB-TOOL'], 'SECURITY: a qemu.binary found through PATH inside the tree is taken for a case with copies'),
    ('M687', 'tools/project.py',
     '    if "artifact" in case and case["artifact"] != t["build"]["artifact"]:',
     '    if False:',
     ['TST-M5-LAB-TOOL'], "SECURITY: a case with copies naming an artifact other than the target's (the same bytes under another name included) is not refused"),
    ('M688', 'tools/project.py',
     '    for field in ("disk_files", "qemu_extra"):\n        out += [f"{field} on the case"]',
     '    for field in ("qemu_extra",):\n        out += [f"{field} on the case"]',
     ['TST-M5-LAB-TOOL'], 'SECURITY: disk_files in a case with copies is not refused'),
    ('M689', 'tools/project.py',
     '    for field in ("disk_files", "qemu_extra"):\n        out += [f"{field} on the case"] if field in case else []\n',
     '    for field in ("disk_files",):\n        out += [f"{field} on the case"] if field in case else []\n',
     ['TST-M5-LAB-TOOL'], 'SECURITY: qemu_extra in a case with copies is not refused'),
    ('M690', 'tools/project.py',
     '        out += [f"{field} on phase {i}" for i, ph in items if field in ph]',
     '        out += []',
     ['TST-M5-LAB-TOOL'], 'SECURITY: disk_files or qemu_extra on a phase of a case with copies is not refused'),
    ('M691', 'tools/project.py',
     '    if "${DISK" in json.dumps(case.get("host_checks", [])):',
     '    if False:',
     ['TST-M5-LAB-TOOL'], 'SECURITY: a host check naming ${DISK in a case with copies is not refused'),
    ('M692', 'tools/project.py',
     '    if not isinstance(copies, list) or not copies or not all(',
     '    if not isinstance(copies, list) or not all(',
     ['TST-M5-LAB-TOOL'], 'SECURITY: an empty list of copies is not refused'),
    ('M693', 'tools/project.py',
     '        elif name in names:\n            out.append(f"copy {n}: name {name!r} twice")',
     '        elif False:\n            out.append(f"copy {n}: name {name!r} twice")',
     ['TST-M5-LAB-TOOL'], "SECURITY: two copies of one name are not refused (a phase's copy is ambiguous)"),
    ('M694', 'tools/project.py',
     '        if "remove" in c and "replace" in c:',
     '        if False:',
     ['TST-M5-LAB-TOOL'], 'SECURITY: a copy declaring both remove and replace is not refused'),
    ('M695', 'tools/project.py',
     'all(isinstance(v, str) for v in r.values())\n                    and re.fullmatch(WHOLE_RELPATH, r["source"])):',
     'all(isinstance(v, str) for v in r.values())):',
     ['TST-M5-LAB-TOOL'], 'SECURITY: a replacement source outside the tree (absolute, or through ..) is not refused'),
    ('M696', 'tools/project.py',
     '        out += [f"copy {n}: {p}" for p in volume_path_problems(vol)]',
     '        out += []',
     ['TST-M5-LAB-TOOL'], "SECURITY: a copy's volume path outside check_build_record's rule is not refused"),
    ('M697', 'tools/project.py',
     '        if vol not in held:',
     '        if False:',
     ['TST-M5-LAB-TOOL'], 'SECURITY: a copy naming a volume path the build record does not hold is not refused'),
    # M698..M719 (WP-189, round 6; M680-M697 are WP-181's): the run's revision against the tree's
    # own (M698, M699), the volume read back (M700), the volume's digest (M701), the guest's
    # refusals and its bound of sixteen (M702-M714), the elf= base folded (M715), the override
    # filter (M716), the recorded revision (M717), the recipe's order (M718), the crate's name (M719).
    ('M698', "tools/project.py",
     '        if RUN_TREE and RUN_TREE[0] != revision:\n',
     '        if False:\n',
     ['TST-M5-LAB-TOOL'], "SECURITY: the run's revision (begin_run's git(), GIT_DIR naming another repository) is not compared with the tree's own: the run names one revision and the volume's record another"),
    ('M699', "tools/project.py",
     '        revision = tree_revision(ROOT)\n',
     '        revision = tree_revision(ROOT) or (RUN_TREE[0] if RUN_TREE else None)\n',
     ['TST-M5-LAB-TOOL'], "SECURITY: a tree with no repository of its own inside another falls back to the run's revision, the outer repository's HEAD, and makes a volume recording it"),
    ('M700', "tools/project.py",
     '        if digest != line["sha256"]:\n',
     '        if False:\n',
     ['TST-M5-LAB-TOOL'], "SECURITY: a source changed after the recipe read it and before the volume was made is not refused: the record's line is not the source it names"),
    ('M701', "tools/project.py",
     '    if sha256_file(img) != record["volume_sha256"]:\n',
     '    if False:\n',
     ['TST-M5-LAB-TOOL'], 'SECURITY: a record whose volume_sha256 is not the image as it is written is kept with that image'),
    ('M702', "tools/project.py",
     '    if len(data) > 1024:\n        return None, "TOO_LARGE"',
     '    if len(data) > 4096:\n        return None, "TOO_LARGE"',
     ['TST-M5-LAB-TOOL'], "SECURITY: an entry over the guest's 1024 bytes is accepted and its image placed at its elf= path"),
    ('M703', "tools/project.py",
     '    if not data.endswith(b"\\n"):\n        return None, "TRUNCATED"',
     '    if not data:\n        return None, "TRUNCATED"',
     ['TST-M5-LAB-TOOL'], 'SECURITY: an entry without its final LF is not refused as TRUNCATED, as the guest refuses it'),
    ('M704', "tools/project.py",
     '        text = data.decode("utf-8")\n',
     '        text = data.decode("latin-1")\n',
     ['TST-M5-LAB-TOOL'], 'SECURITY: an entry that is no UTF-8 is accepted and its image placed'),
    ('M705', "tools/project.py",
     '    if any((b < 0x20 and b != 0x0A) or b == 0x7F for b in data):',
     '    if any(b == 0x7F for b in data):',
     ['TST-M5-LAB-TOOL'], 'SECURITY: an entry holding a control byte (CR, a tab) is not refused as CONTROL_BYTE'),
    ('M706', "tools/project.py",
     '            return None, "SYNTAX"',
     '            continue',
     ['TST-M5-LAB-TOOL'], 'SECURITY: a line without `=` is skipped instead of refusing the entry'),
    ('M707', "tools/project.py",
     '            return None, "UNKNOWN_KEY"',
     '            continue',
     ['TST-M5-LAB-TOOL'], 'SECURITY: a key the guest does not know is skipped instead of refusing the entry'),
    ('M708', "tools/project.py",
     '    if len(vals) != len(APP_KEYS):\n        return None, "MISSING_KEY"',
     '    if len(vals) < len(APP_KEYS) - 1:\n        return None, "MISSING_KEY"\n    vals.setdefault("deps", "-")',
     ['TST-M5-LAB-TOOL'], 'SECURITY: an entry without its deps line is accepted with a default the guest does not give'),
    ('M709', "tools/project.py",
     '    if not APP_ID_RE.fullmatch(vals["id"]):',
     '    if not APP_ID_RE.fullmatch(ascii_lower(vals["id"])):',
     ['TST-M5-LAB-TOOL'], 'SECURITY: an id with upper-case letters is folded and accepted, where the guest refuses it as BAD_ID'),
    ('M710', "tools/project.py",
     '    if vals["id"] in APP_RESERVED:',
     '    if vals["id"] in ():',
     ['TST-M5-LAB-TOOL'], 'SECURITY: a reserved id (shell) is accepted and its image placed'),
    ('M711', "tools/project.py",
     'name[0] in APP_EDGE or name[-1] in APP_EDGE or ',
     '',
     ['TST-M5-LAB-TOOL'], 'SECURITY: a name starting or ending with a space is accepted, where the guest refuses it as BAD_NAME'),
    ('M712', "tools/project.py",
     '            if d in seen:\n                return None, "BAD_DEPS"',
     '            if False:\n                return None, "BAD_DEPS"',
     ['TST-M5-LAB-TOOL'], 'SECURITY: a dependency named twice is accepted, where the guest refuses it as BAD_DEPS'),
    ('M713', "tools/project.py",
     '            if d not in APP_DEPS:\n',
     '            if False:\n',
     ['TST-M5-LAB-TOOL'], 'SECURITY: a dependency outside display, config and net is accepted, where the guest refuses it as DEP_NOT_ALLOWED'),
    ('M714', "tools/project.py",
     '        if why is None and len(ids) >= 16:',
     '        if why is None and len(ids) >= 17:',
     ['TST-M5-LAB-TOOL'], "SECURITY: the seventeenth entry is accepted and its image placed, where the guest's registry refuses it as TOO_MANY"),
    ('M715', "tools/project.py",
     '                named.setdefault(ascii_lower(stem), elf_path)',
     '                named.setdefault(stem, elf_path)',
     ['TST-M5-LAB-TOOL'], 'the elf= base is not lower-cased, so no build output matches it and the image stays at /SYSTEM/<STEM>.ELF (the record says nothing is placed: no false record)'),
    ('M716', "tools/project.py",
     '            if cmd[i] == "--add" and ascii_upper(cmd[i + 1].split("=", 1)[0]) in replaced:',
     '            if cmd[i] == "--add" and False:',
     ['TST-M5-LAB-TOOL'], "a case's disk_files no longer remove the volume file they replace, so the volume is given the path twice (the build fails or is refused: no false record)"),
    ('M717', "tools/project.py",
     '"source_revision": revision,',
     '"source_revision": "0" * 40,',
     ['TST-M5-LAB-TOOL'], "SECURITY: the record names a revision that is not the tree's"),
    ('M718', "tools/project.py",
     '    return recipe\n\n\ndef registry_problems',
     '    return sorted(recipe, key=lambda line: line["volume_path"])\n\n\ndef registry_problems',
     ['TST-M5-LAB-TOOL'], 'SECURITY: the recipe is recorded in another order than the volume was given its files, and the record passes'),
    ('M719', "tools/project.py",
     'if e["crate"] != f"user/apps/{stem}" or sources.get(',
     'if sources.get(',
     ['TST-M0-001'], 'SECURITY: a record naming a crate that is not user/apps/<stem> of the image it built is not refused'),
    # M720..M730 (WP-189, round 7): the registry read back (M720), the volume digest of the bytes
    # read (M721), whole forms (M722), fresh=False (M723), and the fifth red team's gaps (M724-M730).
    ('M720', "tools/project.py",
     '    problems += registry_problems(registry, decided, system)\n',
     '',
     ['TST-M5-LAB-TOOL'], "SECURITY: the registry read back from the volume is not compared with the one the placement was decided on, nor the system-binary rule applied to it: an entry rewritten in between to name SVCMGR's image is recorded"),
    ('M721', "tools/project.py",
     '"volume_sha256": hashlib.sha256(data).hexdigest(),',
     '"volume_sha256": sha256_file(img),',
     ['TST-M5-LAB-TOOL'], 'SECURITY: volume_sha256 is taken from the file after the read-back, not from the bytes it saw: an image changed during the read-back is recorded'),
    ('M722', "tools/project.py",
     '    problems, lines, sources = whole_form_problems(record), {}, {}',
     '    problems, lines, sources = [], {}, {}',
     ['TST-M0-001'], 'SECURITY: a record field ending in a newline (a digest, the revision, a path, the version) passes the check'),
    ('M723', "tools/project.py",
     '    overrides = disk_file_args(files, out)\n    if making:',
     '    overrides = disk_file_args(files, out)\n    if True:',
     ['TST-M5-LAB-TOOL'], 'fresh=False remakes an existing disk and its record (what a guest phase wrote is lost; no false record)'),
    ('M724', "tools/project.py",
     '        if ascii_upper(dst) in seen:',
     '        if dst in seen:',
     ['TST-M5-LAB-TOOL'], "two disk_files naming one volume file in two cases of its letters are not refused by disk_file_args (the record's check refuses them later)"),
    ('M725', "tools/project.py",
     '    if not APP_ELF_RE.fullmatch(vals["elf"]):',
     '    if not APP_ELF_RE.search(vals["elf"]):',
     ['TST-M5-LAB-TOOL'], 'an elf= with a suffix after the image path is not BAD_ELF (the build then fails: no volume)'),
    ('M726', "tools/project.py",
     'if not 1 <= len(name.encode()) <= 32 or',
     'if not 1 <= len(name.encode()) or',
     ['TST-M5-LAB-TOOL'], 'SECURITY: a name over 32 bytes is accepted and its image placed, where the guest refuses it as BAD_NAME'),
    ('M727', "tools/project.py",
     'or name[-1] in APP_EDGE or APP_NAME',
     'or APP_NAME',
     ['TST-M5-LAB-TOOL'], 'SECURITY: a name ending in a space is accepted and its image placed, where the guest refuses it as BAD_NAME'),
    ('M728', "tools/project.py",
     ' or APP_NAME_FORBIDDEN.search(name):',
     ':',
     ['TST-M5-LAB-TOOL'], 'SECURITY: a name holding a forbidden character (#) is accepted and its image placed, where the guest refuses it as BAD_NAME'),
    ('M729', "tools/project.py",
     'if not d or not all("a" <= c <= "z" for c in d):',
     'if not d:',
     ['TST-M5-LAB-TOOL'], 'a dependency with a letter outside a-z is refused as DEP_NOT_ALLOWED, not BAD_DEPS (still refused)'),
    ('M730', "tools/project.py",
     'for line in recipe if APP_ENTRY_RE.fullmatch(line["volume_path"])]',
     'for line in recipe if line["volume_path"].endswith(".APP")]',
     ['TST-M5-LAB-TOOL'], 'a *.APP placed outside SYSTEM/APPS/ is read as a registry entry (the build is refused: no false record)'),
    # M731, M732 (WP-189, round 8): an entry removed after the decision (M731); the manifests the
    # volume takes (M732).
    ('M731', "tools/project.py",
     '    for path in list(registry) + [p for p in decided if p not in registry]:',
     '    for path in list(registry):',
     ['TST-M5-LAB-TOOL'], "SECURITY: an entry removed after the decision (its image placed for it) is not refused: the volume's registry is compared only over its own entries (the red team's R03)"),
    ('M732', "tools/project.py",
     '    for man in sorted((ROOT / "platform" / target_name / "manifests").glob("*.txt")):\n        if man.is_file():',
     '    for man in sorted((ROOT / "platform" / target_name / "manifests").glob("*")):\n        if man.is_file():',
     ['TST-M5-LAB-TOOL'], 'system_binaries reads manifests the volume does not take, refusing an entry no binary the system loads stands behind (no false record)'),
    # M733-M737 (WP-198, the examination of the evidence gate): the automation log's append-only
    # rule fails closed on a copy git cannot read (M733 a parent's, M734 HEAD's for the working
    # tree); a pull_request run publishes no evidence branch (M735); the import's call sites of the
    # attempt rule (M736) and of the repository rule (M737).
    ('M733', 'tools/project.py',
     '                if held and b is None:\n',
     '                if False:\n',
     ['TST-M0-001'], "SECURITY: a parent's copy of the automation log that git cannot read is dropped: a rewrite of it passes the gate (SHOULD FIX-1)"),
    ('M734', 'tools/project.py',
     '            if held and before is None:\n',
     '            if False:\n',
     ['TST-M0-001'], "SECURITY: HEAD's copy of the automation log that git cannot read is dropped: an uncommitted rewrite of it passes the gate"),
    ('M735', '.github/workflows/verify.yml',
     "        if: ${{ !cancelled() && steps.adopt.outcome == 'success' && (github.event_name == 'push' || github.event_name == 'workflow_dispatch') }}\n",
     "        if: ${{ !cancelled() && steps.adopt.outcome == 'success' }}\n",
     ['TST-M0-003'], "SECURITY: a pull_request run of verify.yml pushes a ci-evidence branch"),
    ('M736', 'tools/project.py',
     '    why = attempt_refusal(run_id, info)\n',
     '    why = None\n',
     ['TST-M0-007'], "SECURITY: the import takes a run whose jobs mix attempts (the call site of the attempt rule)"),
    ('M737', 'tools/project.py',
     '    origin = run_origin_refusal(run_id, info)\n',
     '    origin = None\n',
     ['TST-M0-007'], "SECURITY: the import takes a run of another repository (the call site of the repository rule)"),
    # M738, M739 (WP-198 round 2): a copy the parent's tree does not hold read as unreadable (M738,
    # the auditor's X1: an honest merge refused); the parents of a commit lost (M739, SF-1).
    ('M738', 'tools/project.py',
     '    if t.returncode == 0 and not t.stdout:\n        return False, None\n',
     '    if False:\n        return False, None\n',
     ['TST-M0-001'], "a merge appending to the automation log, one parent not holding it, is refused (no false record passes)"),
    ('M739', 'tools/project.py',
     '        c, parents = ids[0], ids[1:]\n',
     '        c, parents = ids[0], []\n',
     ['TST-M0-001'], "SECURITY: a commit's parents are not read: a rewrite of the automation log passes the gate (SF-1)"),
    # M875-M879 (WP-198, the red team's finding of 2026-12-05 and the auditor's): a merge's parents
    # beyond the first (M875) or beyond the second (M876) are not read; its last parent alone (M877),
    # its last two (M878), or its first and last (M879) are.
    ('M875', 'tools/project.py',
     '        c, parents = ids[0], ids[1:]\n',
     '        c, parents = ids[0], ids[1:2]\n',
     ['TST-M0-001'], "SECURITY: a merge's first parent alone is read: a merge dropping a line its second parent appended to the automation log passes the gate"),
    ('M876', 'tools/project.py',
     '        c, parents = ids[0], ids[1:]\n',
     '        c, parents = ids[0], ids[1:3]\n',
     ['TST-M0-001'], "SECURITY: a merge's first two parents alone are read: an octopus merge dropping a line its third parent appended to the automation log passes the gate"),
    ('M877', 'tools/project.py',
     '        c, parents = ids[0], ids[1:]\n',
     '        c, parents = ids[0], ids[-1:]\n',
     ['TST-M0-001'], "SECURITY: a merge's last parent alone is read: a merge dropping a line its first parent appended to the automation log passes the gate"),
    ('M878', 'tools/project.py',
     '        c, parents = ids[0], ids[1:]\n',
     '        c, parents = ids[0], ids[-2:]\n',
     ['TST-M0-001'], "SECURITY: a merge's last two parents alone are read: an octopus merge dropping a line its first parent appended to the automation log passes the gate"),
    ('M879', 'tools/project.py',
     '        c, parents = ids[0], ids[1:]\n',
     '        c, parents = ids[0], ids[1:2] + ids[-1:]\n',
     ['TST-M0-001'], "SECURITY: a merge's first and last parents alone are read: an octopus merge dropping a line its second parent appended to the automation log passes the gate"),
    # M913-M918 (WP-198, the red team's pass of 2026-12-05 on the follow-up): the log's rule read on
    # the first changed path alone (M913), as containment (M914), not on a change of type (M915), as
    # a prefix without the last terminator (M916) or as equal lines (M917); a merge's diff not read
    # against each parent (M918).
    ('M913', 'tools/project.py',
     '        if any(path == AUTOMATION_LOG and status not in ("", "A") for status, path in zip(f[0::2], f[1::2])):\n',
     '        if any(path == AUTOMATION_LOG and status not in ("", "A") for status, path in list(zip(f[0::2], f[1::2]))[:1]):\n',
     ['TST-M0-001'], "SECURITY: the log's rule is read on a commit's first changed path alone: a commit adding a run directory, whose name sorts first, and rewriting the automation log passes the gate"),
    ('M914', 'tools/project.py',
     '            if after is None or any(not after.startswith(b) for b in before):\n',
     '            if after is None or any(b not in after for b in before):\n',
     ['TST-M0-001'], "SECURITY: a parent's copy of the automation log contained in the commit's passes as a prefix: a line put before the log's first passes the gate"),
    ('M915', 'tools/project.py',
     '        if any(path == AUTOMATION_LOG and status not in ("", "A") for status, path in zip(f[0::2], f[1::2])):\n',
     '        if any(path == AUTOMATION_LOG and status in ("M", "D") for status, path in zip(f[0::2], f[1::2])):\n',
     ['TST-M0-001'], "SECURITY: a change of type of the automation log is not read: the log made a symbolic link to other text passes the gate"),
    ('M916', 'tools/project.py',
     '            if after is None or any(not after.startswith(b) for b in before):\n',
     '            if after is None or any(not after.startswith(b.rstrip(b"\\n")) for b in before):\n',
     ['TST-M0-001'], "SECURITY: the parent's copy of the automation log is compared without its last terminator: the last line's terminator rewritten passes the gate"),
    ('M917', 'tools/project.py',
     '            if after is None or any(not after.startswith(b) for b in before):\n',
     '            if after is None or any(not after.startswith(b) and after.splitlines() != b.splitlines() for b in before):\n',
     ['TST-M0-001'], "SECURITY: the automation log is compared by lines: the last line's terminator rewritten passes the gate"),
    ('M918', 'tools/project.py',
     '        t = subprocess.run(["git", "diff-tree", "-r", "-m", "-z", "--no-renames", "--no-commit-id", "--name-status", c, "--", "evidence"],\n',
     '        t = subprocess.run(["git", "diff-tree", "-r", "-z", "--no-renames", "--no-commit-id", "--name-status", c, "--", "evidence"],\n',
     ['TST-M0-001'], "SECURITY: a merge's diff is not read against each parent: a merge dropping a line a parent appended to the automation log passes the gate"),
    # M919, M920 (WP-198, the auditor's fourth reading of the follow-up): the log's rule read on a
    # commit's last changed path alone (M919) or on its first two (M920).
    ('M919', 'tools/project.py',
     '        if any(path == AUTOMATION_LOG and status not in ("", "A") for status, path in zip(f[0::2], f[1::2])):\n',
     '        if any(path == AUTOMATION_LOG and status not in ("", "A") for status, path in list(zip(f[0::2], f[1::2]))[-1:]):\n',
     ['TST-M0-001'], "SECURITY: the log's rule is read on a commit's last changed path alone: a merge keeping its second parent's line over the line and run directory its first parent added passes the gate"),
    ('M920', 'tools/project.py',
     '        if any(path == AUTOMATION_LOG and status not in ("", "A") for status, path in zip(f[0::2], f[1::2])):\n',
     '        if any(path == AUTOMATION_LOG and status not in ("", "A") for status, path in list(zip(f[0::2], f[1::2]))[:2]):\n',
     ['TST-M0-001'], "SECURITY: the log's rule is read on a commit's first two changed paths alone: a commit adding two files under a run directory and rewriting the automation log passes the gate"),
    # M740..M762 (WP-194): the checked import's official run record (A1, A2), the gate's binding to
    # source_revision (B1, B2) and the strict close rule (C2); M763-M767 (the gate claim) went with it in round 2.
    ('M740', 'tools/project.py',
     '    if info.get("path") != want:',
     '    if False:',
     ['TST-M0-007'], "SECURITY: the run's workflow path is not compared: a run of any workflow file, named verify, is imported (A1)"),
    ('M741', 'tools/project.py',
     '    if info.get("path") != want:',
     '    if str(info.get("path")).strip().removeprefix("./").lower() != want:',
     ['TST-M0-007'], 'SECURITY: the workflow path compared after case folding, a ./ prefix and spaces dropped: a run of .github/workflows/Verify.yml is imported (A1)'),
    ('M742', 'tools/project.py',
     'want = WORKFLOW_PATHS["mutants" if run_id.startswith("mutants-") else "verify"]',
     'want = info.get("path") if info.get("path") in WORKFLOW_PATHS.values() else WORKFLOW_PATHS["verify"]',
     ['TST-M0-007'], 'SECURITY: a mutants-<id> import accepts a verify run (or the reverse): the kind of import no longer picks its workflow file (A1)'),
    ('M743', 'tools/project.py',
     '    if at_head is None:\n        return f"{want} is not in the tree at HEAD"',
     '    if False:\n        return f"{want} is not in the tree at HEAD"',
     ['TST-M0-007'], 'the workflow file absent at HEAD is refused as differing bytes, not named as absent (still refused)'),
    ('M744', 'tools/project.py',
     '    if git_blob(head, want) != at_head:',
     '    if False:',
     ['TST-M0-007'], "SECURITY: a run of an edited workflow file (one byte) is imported: its bytes at the run's head are not compared with HEAD's (A1)"),
    ('M745', 'tools/project.py',
     '        if have != attempt or isinstance(have, bool):',
     '        if False:',
     ['TST-M0-007'], "SECURITY: a job of an earlier attempt (a partial re-run) is imported beside the run's attempt (A2)"),
    ('M746', 'tools/project.py',
     '    if not info.get("jobs"):',
     '    if False:',
     ['TST-M0-007'], 'SECURITY: a run whose jobs GitHub does not list is imported: no job is checked for its attempt (A2)'),
    ('M747', 'tools/project.py',
     '        if data is None:\n            return None, why',
     '        if data is None:\n            break',
     ['TST-M0-007'], 'a failing jobs call is refused as a run listing no job, not blocked (still refused)'),
    ('M748', 'tools/project.py',
     'jobs?filter=latest&per_page={JOBS_PAGE}',
     'jobs?per_page={JOBS_PAGE}',
     ['TST-M0-007'], "the jobs are read without filter=latest: earlier attempts' jobs refuse an honest re-run (no false record)"),
    ('M749', 'tools/project.py',
     '            check_bound_heads(recs, by_id, st["source_revision"], pb)',
     '            pass',
     ['TST-M0-001'], 'SECURITY: under --gate a done item or a passed stage resting on a run of another commit than source_revision passes (B1)'),
    ('M750', 'tools/project.py',
     '        elif have != src:',
     '        elif False:',
     ['TST-M0-001'], 'SECURITY: a bound run of another head is not compared with source_revision (B1)'),
    ('M751', 'tools/project.py',
     '        have = ci.get("head_sha") if isinstance(ci, dict) else None',
     '        have = ci.get("sha") if isinstance(ci, dict) else None',
     ['TST-M0-001'], 'SECURITY: a pull_request run is bound by its merge commit: a run whose merge commit is source_revision but whose head is not passes (B1)'),
    ('M752', 'tools/project.py',
     '            out += [(f"stages/{s[\'id\']}", e) for e in s.get("gate_evidence_refs") or []]',
     '            pass',
     ['TST-M0-001'], "SECURITY: a passed stage's gate refs are not bound to source_revision (B1)"),
    ('M753', 'tools/project.py',
     '        if wi["status"] == "done":\n            tests.update(wi["test_ids"])',
     '        if False:\n            tests.update(wi["test_ids"])',
     ['TST-M0-001'], "SECURITY: a done item's evidence and tests are not bound to source_revision (B1)"),
    ('M754', 'tools/project.py',
     ' and parts[1] not in old_runs',
     '',
     ['TST-M0-001'], 'SECURITY: a file changed, added or removed in a run directory source_revision already holds passes the gate (B2)'),
    ('M755', 'tools/project.py',
     '    if path in STATE_FILE_MAY_MOVE or path == AUTOMATION_LOG:\n        return True',
     '    if path in STATE_FILE_MAY_MOVE or path.startswith("evidence/automation/"):\n        return True',
     ['TST-M0-001'], 'SECURITY: any file under evidence/automation/ passes the gate as the automation log (B2)'),
    ('M756', 'tools/project.py',
     'bool(RUN_DIR_RE.fullmatch(parts[1]))',
     'True',
     ['TST-M0-001'], 'SECURITY: any directory under evidence/ (evidence/ci/, evidence/notes/) passes the gate as a new run directory (B2)'),
    ('M757', 'tools/project.py',
     '                why = close_ref_refusal(e, v, by_id, pb, jobs_ok=not wi["test_ids"], own=None if wi["id"] in OWN_TEST_EXEMPT else set(wi["test_ids"])) if pb.strict else None',
     '                why = None',
     ['TST-M0-001'], 'SECURITY: under --strict a done item on a plain file, a FAIL run or a run of a test the records do not hold passes (C2)'),
    ('M758', 'tools/project.py',
     '        return f"{e}, a file, not a run directory"',
     '        return None',
     ['TST-M0-001'], 'SECURITY: under --strict a close on a plain file (CLAUDE.md) passes (C2)'),
    ('M759', 'tools/project.py',
     '    if v.get("verdict") != "PASS":\n        return f"{e} of verdict',
     '    if False:\n        return f"{e} of verdict',
     ['TST-M0-001'], 'SECURITY: under --strict a done item on a FAIL run passes (C2)'),
    ('M760', 'tools/project.py',
     '    if v.get("test_id") not in by_id["tests"]:',
     '    if False:',
     ['TST-M0-001'], 'SECURITY: under --strict a close on a run of a test the records do not hold passes (C2)'),
    ('M761', 'tools/project.py',
     'jobs_ok=not wi["test_ids"], own=',
     'jobs_ok=True, own=',
     ['TST-M0-001'], 'SECURITY: under --strict a done item naming a test passes on a CI jobs record (C2)'),
    ('M762', 'tools/project.py',
     '            if why and not (pb.gate and v):',
     '            if False:',
     ['TST-M0-001'], 'SECURITY: under --strict a passed stage on a plain file or a run of a test the records do not hold passes (C2)'),
    ('M770', 'tools/project.py',
     '    inputs = digests_for(GOVERNING_INPUTS) | dict(inputs)  # WP-195: every verdict, whatever wrote it',
     '    inputs = dict(inputs)',
     ['TST-M0-007'], 'SECURITY: a verdict no longer names the governing files, so a changed judge or workflow leaves the verdicts it gave fresh'),
    ('M771', 'tools/project.py',
     'GOVERNING_INPUTS = (".github/workflows/verify.yml", ".github/workflows/mutants.yml", "tools/project.py",',
     'GOVERNING_INPUTS = (".github/workflows/mutants.yml", "tools/project.py",',
     ['TST-M0-001'], 'SECURITY: verify.yml is no governing file: a verdict of an edited verify workflow stays fresh'),
    ('M772', 'tools/project.py',
     '"tools/fat32.py", "tools/schemas_gen.py",\n',
     '"tools/fat32.py",\n',
     ['TST-M0-001'], 'SECURITY: tools/schemas_gen.py, which the judge runs, is no governing file: its change stales nothing'),
    ('M773', 'tools/project.py',
     '    if lack and verdict["verdict"] != "NEEDS_REEVALUATION" and (pb.gate or',
     '    if False and verdict["verdict"] != "NEEDS_REEVALUATION" and (pb.gate or',
     ['TST-M0-001'], 'SECURITY: a verdict that does not name a governing file stays fresh by not having looked'),
    ('M774', 'tools/project.py',
     '    if pb.gate:\n        return True',
     '    if pb.gate:\n        return verdict.get("test_id") not in pb.warn_only_tests',
     ['TST-M0-001'], 'SECURITY: the gate passes an older mutation gate whose verdict lacks a governing file'),
    ('M775', 'tools/project.py',
     ' and (pb.gate or run.get("schema_version") == RUN_SCHEMA_VERSION):',
     ' and (run.get("schema_version") == RUN_SCHEMA_VERSION):',
     ['TST-M0-001'], 'the gate no longer asks a legacy 1.0.0 run for the governing files (still refused there without a receipt)'),
    ('M776', 'tools/project.py',
     '    if rests_on_build(case):\n        inputs |= digests_for(BUILD_LOCK_INPUTS)',
     '    if rests_on_build(case):\n        pass',
     ['TST-M0-007'], 'a cargo host test or a mutation gate no longer names Cargo.toml and Cargo.lock'),
    ('M777', 'tools/project.py',
     '    return case["command"][0] == "cargo" or case.get("builds") is True',
     '    return case["command"][0] == "cargo"',
     ['TST-M0-007'], 'the marked host tests (the mutation gates, tests/test_text.py cases) are no builds: their verdicts do not name Cargo.toml and Cargo.lock'),
    ('M778', 'tools/project.py',
     '    if any(step[0] == "cargo" for step in t["build"].get("steps", ())):\n        inputs |= digests_for(BUILD_LOCK_INPUTS)',
     '    if False:\n        inputs |= digests_for(BUILD_LOCK_INPUTS)',
     ['TST-M0-007'], "a cargo target's build test and guest cases no longer name Cargo.toml and Cargo.lock"),
    # M779..M784 (WP-181; M785-M789 are WP-200's): the phases against the copies, and a case with
    # copies refused until WP-201's runner exists.
    ('M779', 'tools/project.py',
     '    if not items:\n        out.append("a case with copies has no phases")',
     '    if False:\n        out.append("a case with copies has no phases")',
     ['TST-M5-LAB-TOOL'], 'SECURITY: a case with copies and no phases is not refused as such'),
    ('M780', 'tools/project.py',
     '        elif not isinstance(ph["copy"], str) or ph["copy"] not in names:',
     '        elif not isinstance(ph["copy"], str):',
     ['TST-M5-LAB-TOOL'], 'SECURITY: a phase naming a copy the case does not declare is not refused'),
    ('M781', 'tools/project.py',
     '        if len(ns) > 1:',
     '        if False:',
     ['TST-M5-LAB-TOOL'], 'SECURITY: two phases on one copy are not refused (the second meets what the first left)'),
    ('M782', 'tools/project.py',
     '    out += [f"copy {name!r} is booted by no phase" for name in names if name not in booted]',
     '    out += []',
     ['TST-M5-LAB-TOOL'], 'SECURITY: a copy booted by no phase is not refused'),
    ('M783', 'tools/project.py',
     '    if isinstance(first, str) and first in names and {"remove", "replace"} & set(names[first]):',
     '    if False:',
     ['TST-M5-LAB-TOOL'], 'SECURITY: a first phase on a derived copy is not refused'),
    ('M784', 'tools/project.py',
     '    if copy_refused or "copies" in copied:',
     '    if copy_refused:',
     ['TST-M5-LAB-TOOL'], 'SECURITY: a case with copies that passes its checks boots the ordinary disk in silence'),
    # M830..M842 (WP-195 round 2 and WP-194's T9a): the lack rule over a verdict naming no
    # governing file and the staleness comparison (T4), text_check.py (T1), a marked host build
    # (T2), the target's own directory (T6), --this-run (T7), mutants.yml's publish step (T9a).
    ('M830', 'tools/project.py',
     '    if lack and verdict["verdict"] != "NEEDS_REEVALUATION" and',
     '    if 0 < len(lack) < len(GOVERNING_INPUTS) and verdict["verdict"] != "NEEDS_REEVALUATION" and',
     ['TST-M0-001'], 'SECURITY: a verdict naming no governing file (every verdict committed before WP-195) stays fresh'),
    ('M831', 'tools/project.py',
     '    lack = [g for g in GOVERNING_INPUTS if g not in verdict["inputs"] and (ROOT / g).is_file()]',
     '    lack = [g for g in GOVERNING_INPUTS if g not in verdict["inputs"] and (ROOT / g).is_file() and any(h in verdict["inputs"] for h in GOVERNING_INPUTS)]',
     ['TST-M0-001'], 'SECURITY: the lack is asked only of a verdict that names one governing file, so the committed verdicts pass'),
    ('M832', 'tools/project.py',
     '        if sha256_file(ip) != dig:\n            stale.append(inp)',
     '        if sha256_file(ip) != dig and inp not in GOVERNING_INPUTS:\n            stale.append(inp)',
     ['TST-M0-001'], 'SECURITY: a changed governing file named by the verdict stales nothing'),
    ('M833', 'tools/project.py',
     '"tools/schemas_gen.py",\n                    "tools/text_check.py")',
     '"tools/schemas_gen.py")',
     ['TST-M0-007'], "SECURITY: tools/text_check.py, TST-M5-TEXT-GUEST's host check, is no governing file"),
    ('M834', 'tools/project.py',
     '{"id": "TST-M5-BIDI", "builds": True, "command":',
     '{"id": "TST-M5-BIDI", "command":',
     ['TST-M0-007'], 'TST-M5-BIDI, whose file builds with cargo, is not marked: its verdict lacks Cargo.toml and Cargo.lock'),
    ('M835', 'platform/pc-qemu/target.json',
     '      "platform/pc-qemu/**/*",\n',
     '',
     ['TST-M0-007'], "pc-qemu's expect, lab and registry files are no inputs of its verdicts"),
    ('M836', 'tools/project.py',
     '    if pb.this_run:\n        return native_to_this_run(run, p)',
     '    if pb.this_run:\n        return False',
     ['TST-M0-001'], "SECURITY: --this-run passes a stale verdict of the run's own evidence"),
    ('M837', 'tools/project.py',
     '        if a.this_run and a.gate:',
     '        if False:',
     ['TST-M0-001'], 'SECURITY: --this-run is accepted with --gate, softening the stage gate'),
    ('M838', '.github/workflows/mutants.yml',
     '          echo "::add-mask::$auth"\n',
     '',
     ['TST-M0-003'], "SECURITY: the token's header is not masked in mutants.yml's publish step"),
    ('M839', '.github/workflows/mutants.yml',
     '          /usr/bin/git -c core.hooksPath=/dev/null -c core.fsmonitor=false -c "http.https',
     '          git -c "http.https',
     ['TST-M0-003'], "SECURITY: mutants.yml's push runs the repository's hooks with the token's header"),
    ('M840', '.github/workflows/mutants.yml',
     '          GIT_CONFIG_GLOBAL: /dev/null\n          GIT_CONFIG_NOSYSTEM: 1\n',
     '',
     ['TST-M0-003'], "SECURITY: mutants.yml's publish step reads the global and system git config"),
    ('M841', '.github/workflows/mutants.yml',
     '          unset GIT_TRACE GIT_TRACE_CURL GIT_CURL_VERBOSE GIT_TRACE_REDACT GIT_TRACE_PACKET GIT_TRACE2 GIT_TRACE2_EVENT GIT_TRACE2_PERF\n',
     '',
     ['TST-M0-003'], "SECURITY: a trace variable left by earlier code prints mutants.yml's push with its header"),
    ('M842', '.github/workflows/mutants.yml',
     'push -q -f origin "ci-evidence/mutants-',
     'push -q origin "ci-evidence/mutants-',
     ['TST-M0-003'], "a re-run's mutation evidence no longer replaces the earlier attempt's branch"),
    # M843..M845 (WP-181 round 2: the red team's RT-E and the misplaced keys, S6).
    ('M843', 'tools/project.py',
     'names a copy in a case without copies" for i, ph in items if "copy" in ph]',
     'names a copy in a case without copies" for i, ph in items if ph.get("copy")]',
     ['TST-M5-LAB-TOOL'], 'SECURITY: a null or empty copy on a phase of a case without copies is not refused (RT-E)'),
    ('M844', 'tools/project.py',
     '["copy on the case"] * ("copy" in case)',
     '[] * ("copy" in case)',
     ['TST-M5-LAB-TOOL'], 'SECURITY: `copy` on the case is not refused: the ordinary disk boots in silence (S6)'),
    ('M845', 'tools/project.py',
     '[f"copies on phase {i}" for i, ph in items if "copies" in ph]',
     '[]',
     ['TST-M5-LAB-TOOL'], 'SECURITY: `copies` on a phase is not refused: the ordinary disk boots in silence (S6)'),
    # M790..M821 (WP-194 round 2): gate.yml (R1), the manifest (R2), the import's reading of the run (R3),
    # the binding's sabotages (R4) and the frozen exemption (R5); M805 unused.
    ('M790', '.github/workflows/gate.yml',
     '--deepen=200 origin "$HEAD_SHA"',
     '--deepen=200 origin',
     ['TST-M0-003'], "gate.yml fetches without the head's sha: about 500 branches (availability, no false verdict)"),
    ('M791', '.github/workflows/gate.yml',
     'git fetch -q --no-tags --filter=blob:none --deepen=200',
     'git fetch -q --no-tags --deepen=200',
     ['TST-M0-003'], 'gate.yml fetches the blobs of 200 commits of a 25 GB evidence history (availability)'),
    ('M792', '.github/workflows/gate.yml',
     '          ref: ${{ github.event.pull_request.head.sha || github.sha }}',
     '          ref: ${{ github.sha }}',
     ['TST-M0-003'], "SECURITY: gate.yml judges a pull request's merge commit, not the committed head the records claim (R1)"),
    ('M793', '.github/workflows/gate.yml',
     '    timeout-minutes: 25\n    steps:',
     '    timeout-minutes: 25\n    continue-on-error: true\n    steps:',
     ['TST-M0-003'], "SECURITY: a red gate on main's push run no longer fails the gate check main's moves rest on (R1)"),
    ('M794', '.github/workflows/gate.yml',
     '        run: python3 tools/project.py validate-records --gate',
     '        run: python3 tools/project.py validate-records --strict',
     ['TST-M0-003'], 'SECURITY: gate.yml runs --strict: stale mutation gates and unbound runs pass the required check (R1)'),
    ('M795', '.github/workflows/verify.yml',
     '          python3 tools/project.py evidence-manifest --run "$GITHUB_RUN_ID" --annotate\n',
     '',
     ['TST-M0-003'], "verify's merge job prints no manifest: every import of its runs is refused (denial only)"),
    ('M796', '.github/workflows/mutants.yml',
     '          python3 tools/project.py evidence-manifest --run "$GITHUB_RUN_ID" --annotate || echo "no run directory of this run: no manifest"\n',
     '          echo "no run directory of this run: no manifest"\n',
     ['TST-M0-003'], 'mutants.yml prints no manifest: every import of its runs is refused (denial only)'),
    ('M797', 'tools/project.py',
     '        if have != got[0]:\n            print(f"import refused: the branch\'s directories',
     '        if False:\n            print(f"import refused: the branch\'s directories',
     ['TST-M0-007'], "SECURITY: a hand-pushed ci-evidence branch with a forged PASS imports: the branch's manifest is not compared with the run's annotation (R2)"),
    ('M798', 'tools/project.py',
     '            if f.is_file() and rel != "import.json":\n                lines.append(',
     '            if f.is_file() and rel not in ("import.json", "stdout.log"):\n                lines.append(',
     ['TST-M0-001'], "SECURITY: the manifest leaves stdout.log out: a run's output changed after the run passes the gate (R2)"),
    ('M799', 'tools/project.py',
     '    if len(found) > 1:\n        return None, (E_VALIDATION, f"{where} of run {run_id} carries',
     '    if False:\n        return None, (E_VALIDATION, f"{where} of run {run_id} carries',
     ['TST-M0-007'], 'SECURITY: of two manifest annotations (one printed by code under test) the first is trusted (R2)'),
    ('M800', 'tools/project.py',
     '    if not isinstance(value, str) or not HEX64.fullmatch(value):',
     '    if not isinstance(value, str):',
     ['TST-M0-007'], 'a manifest annotation that is not 64 hex is refused as a mismatch, not named (still refused)'),
    ('M801', 'tools/project.py',
     '        if have != got[0]:\n            pb.err(w, f"the committed directories',
     '        if False:\n            pb.err(w, f"the committed directories',
     ['TST-M0-001'], 'SECURITY: under --gate a committed directory changed or added by hand under a real run id passes: the manifest is not compared (R2)'),
    ('M802', 'tools/project.py',
     '        if info.get("headSha") != src:',
     '        if False:',
     ['TST-M0-001'], 'SECURITY: under --gate a cited run whose official head is not source_revision passes (R2)'),
    ('M803', 'tools/project.py',
     '            pb.err(w, f"not readable through GitHub\'s API ({why}): the gate fails closed"); continue',
     '            continue',
     ['TST-M0-001'], 'SECURITY: under --gate an unreadable API (or a run id it does not know) skips the run instead of failing closed (R2)'),
    ('M804', 'tools/project.py',
     '            check_run_manifests(recs, st["source_revision"], pb)',
     '            pass',
     ['TST-M0-001'], 'SECURITY: under --gate no cited run is read through the API: forged or hand-made directories pass (R2)'),
    ('M806', 'tools/project.py',
     '    if info.get("repository") != mine:',
     '    if False:',
     ['TST-M0-007'], 'SECURITY: a run of another repository imports (R3)'),
    ('M807', 'tools/project.py',
     '    if info.get("head_repository") != mine:',
     '    if False:',
     ['TST-M0-007'], "SECURITY: a run whose head is a fork's imports (R3)"),
    # M808 re-anchored (WP-196, D1): the pull request's base is no longer judged; a pull_request
    # run is refused by its event, and the sabotage takes it again.
    ('M808', 'tools/project.py',
     '    if info.get("event") not in RUN_EVENTS:\n',
     '    if info.get("event") not in RUN_EVENTS + ("pull_request",):\n',
     ['TST-M0-007'], "SECURITY: a pull_request run, whose merge commit's workflow file may not be its head's, imports (R3)"),
    ('M809', 'tools/project.py',
     '        if not data["jobs"] or len(data["jobs"]) < JOBS_PAGE or',
     '        if True or not data["jobs"] or len(data["jobs"]) < JOBS_PAGE or',
     ['TST-M0-007'], "SECURITY: the jobs are read on page 1 alone: a stale-attempt job on page 2 imports (R3, the audit's survivor)"),
    ('M810', 'tools/project.py',
     '    if info.get("status") != "completed" or info.get("conclusion") != "success":\n        print(f"import refused: run {run_id} is',
     '    if False:\n        print(f"import refused: run {run_id} is',
     ['TST-M0-007'], 'SECURITY: a failed, cancelled or running run imports (R3)'),
    ('M811', 'tools/project.py',
     '    if not head or subprocess.run(["git", "merge-base", "--is-ancestor", head, "HEAD"], cwd=ROOT, capture_output=True).returncode != 0:\n        return f"the run\'s head',
     '    if not head:\n        return f"the run\'s head',
     ['TST-M0-007'], 'SECURITY: a run whose head is not an ancestor of HEAD is judged by the workflow bytes alone (R3)'),
    ('M812', 'tools/project.py',
     '        if not isinstance(data, dict) or not isinstance(data.get("jobs"), list):',
     '        if not isinstance(data, dict):',
     ['TST-M0-007'], 'a jobs answer without a jobs list crashes the import instead of blocking it (still nothing imported)'),
    ('M813', 'tools/project.py',
     '    if not gh:\n        return None, "gh is not on PATH',
     '    if False:\n        return None, "gh is not on PATH',
     ['TST-M0-007'], 'without gh the import crashes instead of being blocked (still nothing imported)'),
    ('M814', 'tools/project.py',
     '        elif have != src:',
     '        elif have[:8] != str(src)[:8]:',
     ['TST-M0-001'], 'SECURITY: the bound head compared by an 8-character prefix, which can be ground (R4, the red team)'),
    ('M815', 'tools/project.py',
     'bool(RUN_DIR_RE.fullmatch(parts[1]))',
     'bool(RUN_DIR_RE.match(parts[1]))',
     ['TST-M0-001'], "SECURITY: a directory whose name only starts as a run's passes the gate as a new run directory (R4)"),
    ('M816', 'tools/project.py',
     '    if not isinstance(attempt, int) or isinstance(attempt, bool) or attempt < 1:',
     '    if False:',
     ['TST-M0-007'], "SECURITY: a run naming attempt '1' (a string) or 0 imports (R4)"),
    ('M817', 'tools/project.py',
     '        if have != attempt or isinstance(have, bool):',
     '        if have is not None and have != attempt:',
     ['TST-M0-007'], 'SECURITY: a job naming no attempt passes the one-attempt rule (R4)'),
    ('M818', 'tools/project.py',
     '            tests.update(wi["test_ids"])\n            out +=',
     '            out +=',
     ['TST-M0-001'], "SECURITY: a done item's tests' runs are not bound to source_revision (R4)"),
    ('M819', 'tools/project.py',
     '            tests.update(r["test_ids"])\n',
     '',
     ['TST-M0-001'], "SECURITY: the tests a passed stage's requirement names are not bound (R4)"),
    ('M820', 'tools/project.py',
     '            tests.update(t["id"] for t in recs.get("tests", []) if r["id"] in t["requirement_ids"])\n',
     '',
     ['TST-M0-001'], "SECURITY: the tests naming a passed stage's requirement are not bound (R4)"),
    ('M821', 'tools/project.py',
     'own=None if wi["id"] in OWN_TEST_EXEMPT else set(wi["test_ids"])',
     'own=None',
     ['TST-M0-001'], 'SECURITY: every done item may rest on a run of a test not its own (R5)'),
    # M822..M829 (WP-181 round 2: the auditor's B1-B3, the red team's RT-A, RT-B, RT-C, RT-D, RT-F).
    ('M822', 'tools/project.py',
     't["build"]["artifact"] if "copies" in (suite_case or {}) else (suite_case or {}).get("artifact") or t["build"]["artifact"]',
     '(suite_case or {}).get("artifact") or t["build"]["artifact"]',
     ['TST-M5-LAB-TOOL'], "a case with copies resolves its own artifact before its checks: a missing name stops it without a verdict, a name outside the tree or not a string stops the suite (the auditor's B1; nothing boots)"),
    ('M823', 'tools/project.py',
     '    copied = suite_case or t["boot_oracle"]\n',
     '    copied = suite_case or {}\n',
     ['TST-M5-LAB-TOOL'], 'SECURITY: a boot oracle with copies (`boot <target>` with no suite case) boots the ordinary disk in silence (RT-A)'),
    ('M824', 'tools/project.py',
     '"kernel/src/**/*.rs", "user/**/*.rs", "platform/*/target.json"]},',
     '"kernel/src/**/*.rs", "user/**/*.rs"]},',
     ['TST-M5-LAB-TOOL'], "SECURITY: a change to pc-qemu-e0's or virt-qemu-aarch64's target.json leaves TST-M5-LAB-TOOL's verdict fresh (the auditor's B2)"),
    ('M825', 'tools/project.py',
     'found = shutil.which(binary, path=os.pathsep.join(str(ROOT / e) for e in os.environ.get("PATH", os.defpath).split(os.pathsep)))',
     'found = shutil.which(binary)',
     ['TST-M5-LAB-TOOL'], "SECURITY: a `.` or empty PATH entry is read against the tool's working directory, not the launch's (cwd=ROOT): the tree's file runs as QEMU (B3, S1)"),
    ('M826', 'tools/project.py',
     'ROOT.resolve() in Path(found).resolve().parents',
     'ROOT.resolve() in Path(found).parents',
     ['TST-M5-LAB-TOOL'], "SECURITY: a symbolic link outside the tree to the tree's QEMU file or directory passes (RT-F)"),
    ('M827', 'tools/project.py',
     '        if vol not in held:\n            out.append(f"copy {n}: {vol} is no line',
     '        if held and vol not in held:\n            out.append(f"copy {n}: {vol} is no line',
     ['TST-M5-LAB-TOOL'], 'SECURITY: a missing or unreadable build record holds every volume path (RT-B)'),
    ('M828', 'tools/project.py',
     '{"remove", "replace"} & set(names[first])',
     '{"remove"} & set(names[first])',
     ['TST-M5-LAB-TOOL'], 'SECURITY: a first phase on a replaced copy is not refused (RT-C)'),
    ('M829', 'tools/project.py',
     'not COPY_NAME_RE.fullmatch(name)',
     'not COPY_NAME_RE.match(name)',
     ['TST-M5-LAB-TOOL'], 'SECURITY: a copy name is matched at its head alone (plain/../x passes; RT-D)'),
    # WP-181 follow-up (X1–X6): classification and attribution of refused copy cases.
    ('M926', 'tools/project.py',
     'COPY_NAME_RE = re.compile(r"[a-z][a-z0-9-]{0,15}")',
     'COPY_NAME_RE = re.compile(r"[a-z0-9-]{1,16}")',
     ['TST-M5-LAB-TOOL'], 'SECURITY: copy name grammar loses its initial-letter diagnostic (X1)'),
    ('M927', 'tools/project.py',
     'sorted(r) == ["source", "volume_path"]',
     '{"source", "volume_path"} <= set(r)',
     ['TST-M5-LAB-TOOL'], 'SECURITY: additional replacement fields lose their schema diagnostic (X2)'),
    ('M928', 'tools/project.py',
     'if "artifact" in case and case["artifact"] != t["build"]["artifact"]:',
     'if case.get("artifact") and case["artifact"] != t["build"]["artifact"]:',
     ['TST-M5-LAB-TOOL'], 'SECURITY: an explicitly empty artifact is treated as omitted (X3)'),
    ('M929', 'tools/project.py',
     'in json.dumps(case.get("host_checks", [])):',
     'in json.dumps(case.get("host_checks", [])[:1]):',
     ['TST-M5-LAB-TOOL'], 'SECURITY: only the first host check contributes to the disk-reference diagnostic (X4)'),
    ('M930', 'tools/project.py',
     'write_verdict(d, rid, copied["test_id"], "ERROR",',
     'write_verdict(d, rid, t["boot_oracle"]["test_id"], "ERROR",',
     ['TST-M5-LAB-TOOL'], 'SECURITY: a copy refusal is recorded against the default boot test (X5)'),
    ('M931', 'tools/project.py',
     'return record if isinstance(record, dict) else None',
     'return record',
     ['TST-M5-LAB-TOOL'], 'SECURITY: a JSON array is returned where an object or None is required (X6)'),
    # M850..M852 (WP-194 round 3, the final red team's 1): a cited run directory's CI identity.
    ('M850', 'tools/project.py',
     '                ident = run_ci_fields(p)\n                where = f"{kind}/{r.get(\'id\')}"\n',
     '                ident = run_ci_identity(p)\n                if not ident:\n                    continue\n                ident = dict(zip(CI_IDENTITY_FIELDS, ident))\n                where = f"{kind}/{r.get(\'id\')}"\n',
     ['TST-M0-001'], "SECURITY: a cited hand-made directory whose ci.sha is empty leaves its run's check and passes the gate (all(ident) restored)"),
    ('M851', 'tools/project.py',
     '                for k in CI_IDENTITY_FIELDS:\n                    if not ident[k]:\n'
     '                        pb.err(where, f"evidence {e}: run.json ci.{k} is missing or empty (the gate cannot name the run it is of)")\n',
     '',
     ['TST-M0-001'], 'SECURITY: a cited run directory missing a field of its CI identity is not refused by name'),
    ('M852', 'tools/project.py',
     '            ident = run_ci_fields(d)\n            if ident and ident["run_id"] == str(run_id):',
     '            ident = run_ci_identity(d)\n            if ident and ident[0] == str(run_id):',
     ['TST-M0-001'], "SECURITY: a directory of a run whose ci.sha is empty leaves the run's manifest"),
    # M853 (WP-194 round 3, the final audit's G5): docs/ dropped from the trees reset() restores.
    ('M853', 'tests/mutants.py',
     'RESTORED = ("kernel", "user", "tools", "tests", ".github", "platform", "docs")\n',
     'RESTORED = ("kernel", "user", "tools", "tests", ".github", "platform")\n',
     ['TST-M0-005'], 'a mutant of docs/ (M649) stays applied for the rest of its shard and the mutants after it are judged on a changed tree'),
    # M854, M855 (WP-194 round 3, G10): the checkpoint's keep-rule for source_revision.
    ('M854', 'tools/project.py',
     '    check_state_revision(src, head, held)\n    return not held.errors\n',
     '    check_state_revision(src, head, held)\n    return True\n',
     ['TST-M0-001'], 'a checkpoint after a code commit keeps the older source_revision (the gate still refuses it: check_state_revision names the code path)'),
    ('M855', 'tools/project.py',
     '(ps["source_revision"] if revision_holds(ps.get("source_revision"), rev) else rev)',
     'rev',
     ['TST-M0-001'], 'every checkpoint writes HEAD: a close after the records commit needs a new pair of runs (the circular lock back)'),
    # M856 (WP-194 round 3, G3): the job-level continue-on-error restored on pull requests.
    ('M856', '.github/workflows/gate.yml',
     '    timeout-minutes: 25\n    steps:',
     "    timeout-minutes: 25\n    continue-on-error: ${{ github.event_name == 'pull_request' }}\n    steps:",
     ['TST-M0-003'], "SECURITY: a red gate on a pull request may be shown as a green check (continue-on-error restored)"),
    # M857, M858 (WP-194 round 3, G2): core.fsmonitor left to the repository's config, one per file.
    ('M857', '.github/workflows/verify.yml',
     '          /usr/bin/git -c core.hooksPath=/dev/null -c core.fsmonitor=false -c user.name=nawah-ci',
     '          /usr/bin/git -c core.hooksPath=/dev/null -c user.name=nawah-ci',
     ['TST-M0-003'], "SECURITY: verify's publish commit runs a local core.fsmonitor program inside the step that holds the token"),
    ('M858', '.github/workflows/mutants.yml',
     '          /usr/bin/git -c core.hooksPath=/dev/null -c core.fsmonitor=false add -f evidence/',
     '          /usr/bin/git -c core.hooksPath=/dev/null add -f evidence/',
     ['TST-M0-003'], "SECURITY: mutants' publish step runs a local core.fsmonitor program inside the step that holds the token"),
    # M859 (G2): the annotation moved back into the step whose env holds PUSH_TOKEN.
    ('M859', '.github/workflows/mutants.yml',
     '          set -e\n          # -f: a re-run',
     '          set -e\n          python3 tools/project.py evidence-manifest --run "$GITHUB_RUN_ID" --annotate || true\n          # -f: a re-run',
     ['TST-M0-003'], "SECURITY: tools/project.py runs inside the step whose env holds PUSH_TOKEN"),
    # M860..M866 (WP-194 round 3, G4): weaker sabotages, each with its killing case.
    ('M860', 'tools/project.py',
     '            pb.err(w, "gh is not on PATH: the gate cannot read the run (fail closed)"); continue',
     '            continue',
     ['TST-M0-001'], 'SECURITY: with no gh on PATH the gate skips every cited run and passes (fails open)'),
    ('M861', 'tools/project.py',
     '        if info.get("headSha") != src:',
     '        if info.get("headSha") and info.get("headSha") != src:',
     ['TST-M0-001'], "SECURITY: a run whose API record names no head passes the gate's head binding"),
    ('M862', 'tools/project.py',
     '            if f.is_file() and rel != "import.json":',
     '            if f.is_file() and rel not in ("import.json", "run.json"):',
     ['TST-M0-001'], "SECURITY: run.json, which names the run and its head, is left out of the manifest: an edited run.json passes the gate"),
    ('M863', 'tools/project.py',
     '    if info.get("repository") != mine:',
     '    if info.get("repository") and info.get("repository") != mine:',
     ['TST-M0-007'], 'SECURITY: a run whose API record names no repository imports'),
    ('M864', 'tools/project.py',
     'own=None if wi["id"] in OWN_TEST_EXEMPT else set(wi["test_ids"])',
     'own=None if wi["id"] in OWN_TEST_EXEMPT or not wi["test_ids"] else set(wi["test_ids"])',
     ['TST-M0-001'], 'SECURITY: a done item naming no test may rest on any PASS run directory'),
    ('M865', 'tools/project.py',
     '        if info.get("status") != "completed" or info.get("conclusion") != "success":\n            pb.err(w, f"run {rid} is',
     '        if False:\n            pb.err(w, f"run {rid} is',
     ['TST-M0-001'], 'SECURITY: a cited run that failed passes the gate'),
    ('M866', 'tools/project.py',
     '        if info.get("path") not in kinds:\n            pb.err(w,',
     '        if False:\n            pb.err(w,',
     ['TST-M0-001'], "SECURITY: a cited run of another workflow file is not refused by the gate's path rule"),
    # M867 (WP-194 round 3, G9): a symbolic link inside a run directory enters the manifest.
    ('M867', 'tools/project.py',
     '            if f.is_symlink():\n                raise ValueError(',
     '            if False:\n                raise ValueError(',
     ['TST-M0-001'], "SECURITY: a symbolic link in a run directory is hashed as its target's bytes (or skipped, for a directory): content outside what the run wrote passes the manifest"),
    # M868, M869 (WP-195's --this-run, added in WP-194 round 3, G6, the audit's P7 and P8): its own-run rule without a
    # clause (more directories taken as this run's: their staleness an error, stricter, not SECURITY).
    ('M868', 'tools/project.py',
     '            and same(ci.get("run_attempt"), env.get("GITHUB_RUN_ATTEMPT")) and same(ci.get("sha"), env.get("GITHUB_SHA")))\n\n\ndef stale_is_error',
     '            and same(ci.get("sha"), env.get("GITHUB_SHA")))\n\n\ndef stale_is_error',
     ['TST-M0-001'], "--this-run takes another attempt's directory as this run's own"),
    ('M869', 'tools/project.py',
     '    return (not (p / "import.json").exists() and env.get("GITHUB_ACTIONS") == "true"',
     '    return (env.get("GITHUB_ACTIONS") == "true"',
     ['TST-M0-001'], "--this-run takes an imported directory as this run's own"),
    # M870..M874 (WP-194 round 4): a nested cited directory (R4-1), evidence deleted or modified after
    # source_revision (R4-2), the runs of a records-only head (R4-5), done items naming no test (R4-3).
    ('M870', 'tools/project.py',
     '                if p.parent != EVIDENCE or not RUN_DIR_RE.fullmatch(p.name):\n',
     '                if False:\n',
     ['TST-M0-001'], 'SECURITY: a cited run directory nested inside another evidence directory is not refused by its form'),
    ('M871', 'tools/project.py',
     '        dirs += sorted(cited.get(rid, set()) - set(dirs))\n',
     '',
     ['TST-M0-001'], "SECURITY: a cited directory that run_dirs_named does not find stands outside the manifest of the run it claims"),
    ('M872', 'tools/project.py',
     '    evidence_only_added(src, pb, w)\n',
     '',
     ['TST-M0-001'], 'SECURITY: a commit after source_revision deletes a FAIL run (or edits a run directory) and the gate passes'),
    ('M873', 'tools/project.py',
     '            if not isinstance(ci, dict) or ci.get("head_sha") != src:\n                return False\n',
     '            if False:\n                return False\n',
     ['TST-M0-001'], 'the checkpoint keeps source_revision over runs of the records head: they can never be bound (the lock of the audit, availability)'),
    ('M874', 'tools/project.py',
     '                    pb.err(w, f"done naming no test: only {sorted(NO_TEST_DONE)} (NO_TEST_DONE, frozen by id) may close without a test of its own")\n',
     '                    pass\n',
     ['TST-M0-001'], 'SECURITY: any done item may empty its test_ids and close on an old CI jobs record'),
    # M880..M889 (WP-194 round 5): the claims at source_revision may not shrink and its runs bind
    # their tests (R5-1, R5-2), WP-05's one record (R5-3), the automation log append-only (R5-5),
    # hardware records as claims (R5-4). R5-2 is one comparison over the table CLAIM_LISTS: M884
    # removes the comparison itself (a per-kind mutant would only drop a row of the same loop).
    ('M880', 'tools/project.py',
     '        elif ref not in (t.get("evidence_refs") or []) or t.get("verdict") != verdict:\n',
     '        elif False:\n',
     ['TST-M0-001'], "SECURITY: a test set N/A or NOT_RUN or left uncited beside a FAIL run of source_revision passes the gate"),
    ('M881', 'tools/project.py',
     '        if t is None:\n            pb.err(ref, f"a run of source_revision',
     '        if t is None:\n            continue\n            pb.err(ref, f"a run of source_revision',
     ['TST-M0-001'], "SECURITY: a run of source_revision of a test whose record was deleted passes the gate"),
    ('M882', 'tools/project.py',
     '        for rid in sorted(set(then[n]) - set(now[n])):\n',
     '        for rid in []:\n',
     ['TST-M0-001'], 'SECURITY: a record held at source_revision may be deleted after it'),
    ('M883', 'tools/project.py',
     '        if t.get("verdict") == "N/A" and then["tests"].get(tid, {}).get("verdict") != "N/A":\n',
     '        if False:\n',
     ['TST-M0-001'], 'SECURITY: a test may be set N/A after source_revision'),
    ('M884', 'tools/project.py',
     '                for x in sorted(claim_ids(kind, field, old) - claim_ids(kind, field, now[kind][rid])):\n',
     '                for x in []:\n',
     ['TST-M0-001'], 'SECURITY: test_ids, requirement_ids, a stage gate\'s tests and its exit conditions may lose an id after source_revision'),
    ('M885', 'tools/project.py',
     '                    if wi["evidence_refs"] != [path]:\n',
     '                    if False:\n',
     ['TST-M0-001'], 'SECURITY: WP-05 may close on any CI jobs record'),
    ('M886', 'tools/project.py',
     '                        if have != want:\n',
     '                        if False:\n',
     ['TST-M0-001'], "SECURITY: WP-05's jobs record or its run.json may be rewritten"),
    ('M887', 'tools/project.py',
     '            if after is None or any(not after.startswith(b) for b in before):\n',
     '            if False:\n',
     ['TST-M0-001'], 'SECURITY: a commit after source_revision may delete or rewrite the automation log'),
    ('M888', 'tools/project.py',
     '    for h in recs.get("hardware", []):  # round 5 (R5-4): a hardware record\'s evidence is a claim\n',
     '    for h in []:\n',
     ['TST-M0-001'], 'SECURITY: a hardware record may rest on a run of another head'),
    ('M889', 'tools/project.py',
     '                why = close_ref_refusal(e, check_evidence_dir(e, pb, w), by_id, pb, own=set(h.get("test_ids") or []))\n',
     '                why = None\n',
     ['TST-M0-001'], "SECURITY: a hardware record may rest on a run of another test"),
    # M890 (WP-195, 2026-11-30, the first real run of --this-run): an oracle changed since a verdict
    # is this run's to answer for its own evidence (oracle_is_error), a warning for the rest.
    ('M890', 'tools/project.py',
     '        return native_to_this_run(load_json(p / "run.json"), p)\n',
     '        return False\n',
     ['TST-M0-001'], "SECURITY: under --this-run a verdict this run wrote under another oracle than the record's passes"),
    # M891, M892 (WP-194 correction 6, 2026-11-30, the first real cycle on 8e3039d817): the import
    # cites a test's directory only when it is the test's newest run under evidence/ (run_newer).
    # M891: the comparison removed, the import re-points always.
    ('M891', 'tools/project.py',
     '            if prior and run_newer(prior[0], d.name):\n',
     '            if False:\n',
     ['TST-M0-007'], "SECURITY: an older PASS imported after a newer FAIL of the same test puts the record on PASS"),
    # M892: the comparison inverted, the import cites a directory only when an existing run is newer.
    ('M892', 'tools/project.py',
     '            if prior and run_newer(prior[0], d.name):\n',
     '            if prior and run_newer(d.name, prior[0]):\n',
     ['TST-M0-007'], "SECURITY: the import cites the older of two runs of a test, an older PASS covering a newer FAIL"),
    # M893-M895 (WP-194 correction 6, round 2, the red team's R2 and R4): the import's refusals
    # before it writes anything. M893: a newer run under evidence/ cited by no record refuses nothing.
    ('M893', 'tools/project.py',
     '            if tid in cites and prior and run_newer(prior[0], d.name) and f"evidence/{prior[0]}" not in cites[tid]:\n',
     '            if False:\n',
     ['TST-M0-007'], "SECURITY: a planted newer run of a test, cited by no record, makes every later import of the test 'not cited' and keeps the record on an older PASS"),
    # M894: the "not cited by the record" condition inverted.
    ('M894', 'tools/project.py',
     '            if tid in cites and prior and run_newer(prior[0], d.name) and f"evidence/{prior[0]}" not in cites[tid]:\n',
     '            if tid in cites and prior and run_newer(prior[0], d.name) and f"evidence/{prior[0]}" in cites[tid]:\n',
     ['TST-M0-007'], "SECURITY: the import refuses beside a cited newer run and passes beside an uncited one"),
    # M895: a new directory outside the run id's form is imported.
    ('M895', 'tools/project.py',
     '            if not RUN_DIR_RE.fullmatch(n):\n',
     '            if False:\n',
     ['TST-M0-007'], "SECURITY: a run directory named outside the run id's form is imported where the gate's order and newest_runs() skip it"),
    # M910, M911 (WP-197, the examination before a close: rt1, rt1b): a passed stage's claim does
    # not narrow after the evidence. M910: a requirement moved out of a passed stage is not refused.
    ('M910', 'tools/project.py',
     '        if cur is not None and cur.get("stage") != st and now["stages"].get(st, {}).get("gate_status") == "passed":\n',
     '        if False:\n',
     ['TST-M0-001'], "SECURITY: a records-only commit moves a failing test's requirement out of a passed stage and --gate passes"),
    # M911: a passed stage's exit condition naming a failing test is not refused.
    ('M911', 'tools/project.py',
     '                (pb.err if pb.strict else pb.warn)(w, f"passed but its exit condition names test {tid} whose verdict is {tv}")\n',
     '                pass\n',
     ['TST-M0-001'], "SECURITY: a stage stays passed while a test its exit condition names fails"),
    # M912 (WP-197 round 2, rt5): the condition that the stage was passed at source_revision put back.
    ('M912', 'tools/project.py',
     '        if cur is not None and cur.get("stage") != st and now["stages"].get(st, {}).get("gate_status") == "passed":\n',
     '        if cur is not None and cur.get("stage") != st and then["stages"].get(st, {}).get("gate_status") == "passed" and now["stages"].get(st, {}).get("gate_status") == "passed":\n',
     ['TST-M0-001'], "SECURITY: one records commit moves a failing test's requirement out of a stage and closes it passed, and --gate passes (rt5)"),
    # M896-M902 (WP-196, the examination before a close: rt2, rt3, rt4): the gate asks of a cited
    # run what the import asks; the manifest's paths. M896: the import's event rule removed.
    ('M896', 'tools/project.py',
     '    why = event_refusal(run_id, info)\n',
     '    why = None\n',
     ['TST-M0-007'], "SECURITY: a pull_request or schedule run is imported"),
    # M897: the gate's event rule removed.
    ('M897', 'tools/project.py',
     '        why = event_refusal(rid, info)\n',
     '        why = None\n',
     ['TST-M0-001'], "SECURITY: a cited pull_request run, added by hand in a records commit, passes the gate (rt2)"),
    # M898: the gate's repository rule removed.
    ('M898', 'tools/project.py',
     '        origin = run_origin_refusal(rid, info)\n',
     '        origin = None\n',
     ['TST-M0-001'], "SECURITY: a cited run of another repository passes the gate"),
    # M899: the gate's one-attempt rule removed.
    ('M899', 'tools/project.py',
     '        why = attempt_refusal(rid, info)\n',
     '        why = None\n',
     ['TST-M0-001'], "SECURITY: a cited run whose jobs mix attempts passes the gate (rt3)"),
    # M900: a directory's attempt not compared with the run's.
    ('M900', 'tools/project.py',
     '            if have != str(info.get("attempt")):\n',
     '            if False:\n',
     ['TST-M0-001'], "SECURITY: a cited directory of another attempt of its run passes the gate"),
    # M901: the manifest takes a path holding a control character.
    ('M901', 'tools/project.py',
     '            if any(ord(c) < 0x20 for c in rel):\n',
     '            if False:\n',
     ['TST-M0-007'], "SECURITY: a file name holding a newline makes two manifest lines one; a deleted log keeps the published manifest (rt4)"),
    # M902 (not SECURITY): verify can no longer be dispatched, so a branch's code commit has no run
    # the import and the gate take before a push to main.
    ('M902', '.github/workflows/verify.yml',
     '  workflow_dispatch:\n',
     '',
     ['TST-M0-003'], "verify is no longer dispatched on a branch: test_verify_can_be_dispatched_on_a_branch FAIL"),
    # M214..M218 (SECURITY, WP-121, files.md v1.7, ADR-0014 item 8): a write the volume cannot
    # hold whole changes nothing. M214: the write no longer asks for the clusters it needs.
    ("M214", "kernel/src/fs/fat32.rs",
     "        if need > have && !self.has_free(need - have)? {\n",
     "        if need > have && !self.has_free(0)? {\n",
     ["TST-M3-FAT32-DISK-FULL"], "SECURITY: a write to an empty file that the volume cannot hold takes what is free, writes, answers no space and loses the clusters, and any process can repeat it: the line carries refused_writes and a free_delta that are not 0 and the host checks find lost clusters, TST-M3-FAT32-DISK-FULL FAIL"),
    # M215: the clusters a call needs are rounded down.
    ("M215", "kernel/src/fs/fat32.rs",
     "        let need = (offset + data.len() as u32).div_ceil(cluster_bytes as u32);\n",
     "        let need = (offset + data.len() as u32) / cluster_bytes as u32;\n",
     ["TST-M3-FAT32-DISK-FULL"], "SECURITY: a write that ends inside a cluster the file does not have passes the question, writes the sectors it has and then finds no cluster: the refused call wrote to the device, the line carries refused_writes that is not 0, TST-M3-FAT32-DISK-FULL FAIL"),
    # M216: the question accepts one free cluster fewer than the call needs.
    ("M216", "kernel/src/fs/fat32.rs",
     "        Ok(want == 0 || self.nth_free(want, self.alloc_end())?.is_some())\n",
     "        Ok(want <= 1 || self.nth_free(want - 1, self.alloc_end())?.is_some())\n",
     ["TST-M3-FAT32-DISK-FULL"], "SECURITY: a write that needs one cluster more than the volume has is let through, takes what is free and loses it: the line carries refused_writes and a free_delta that are not 0 and the host checks find lost clusters, TST-M3-FAT32-DISK-FULL FAIL"),
    # M217: the question asks for every cluster of the file, not for the ones it lacks.
    ("M217", "kernel/src/fs/fat32.rs",
     "        if need > have && !self.has_free(need - have)? {\n",
     "        if need > have && !self.has_free(need)? {\n",
     ["TST-M3-FAT32-DISK-FULL"], "SECURITY: a file that has clusters cannot be extended while fewer clusters are free than it would hold in all, though the volume holds the call: the line carries b_grow=K_E_FS_DISK_FULL, TST-M3-FAT32-DISK-FULL FAIL"),
    # M218: the clusters a file has are counted from its size, not along its chain.
    ("M218", "kernel/src/fs/fat32.rs",
     "        let have = self.chain_len(file.first, need)?;\n",
     "        let have = file.size.div_ceil(cluster_bytes as u32).min(need);\n",
     ["TST-M3-FAT32-DISK-FULL"], "SECURITY: a write into a cluster the chain already holds past the size is refused on a full volume, and on a chain shorter than its size the question would ask for too few: the line carries d_into=K_E_FS_DISK_FULL, TST-M3-FAT32-DISK-FULL FAIL"),
    # M239..M251 (WP-127): the host image check names the longer files and judges the second FAT
    # copy. M239: the first copy's longer files are compared by number only.
    ("M239", "tools/fat32.py",
     "        if expect_longer is not None and names(longer) != wanted(expect_longer):\n",
     "        if False:\n",
     ["TST-M3-FAT32-TOOL"], "SECURITY: `check --faulted --expect-longer NAMES` accepts another file, or another number of extra clusters, along the first FAT copy as long as the count is the same: the host case on the two images with equal counts fails, TST-M3-FAT32-TOOL FAIL"),
    # M240: the second copy's longer files are not compared with what the case names.
    ("M240", "tools/fat32.py",
     "        elif names(longer_o) != wanted(expect_longer_second):\n",
     "        elif False:\n",
     ["TST-M3-FAT32-TOOL"], "SECURITY: `--expect-longer-second` accepts any file longer than its size along the second FAT copy: the host case on the chain longer in the second copy alone fails, TST-M3-FAT32-TOOL FAIL"),
    # M241: a chain longer than its size along the second copy is no problem when no case names it.
    ("M241", "tools/fat32.py",
     "            problems += [f\"FAT{fat}: {name}: chain longer than size\" for name, _ in longer_o]\n",
     "            pass\n",
     ["TST-M3-FAT32-TOOL"], "SECURITY: with --faulted a file longer than its size along the second FAT copy alone, its extra cluster free in the first, passes: the host case fails, TST-M3-FAT32-TOOL FAIL"),
    # M242: the second copy's lost clusters are not compared with the number the case pins.
    ("M242", "tools/fat32.py",
     "        if expect_lost_second is not None and lost_o != expect_lost_second:\n",
     "        if False:\n",
     ["TST-M3-FAT32-TOOL"], "SECURITY: `--expect-lost-second K` accepts any number of clusters marked in the second FAT copy alone: the host case with a hundred of them fails, TST-M3-FAT32-TOOL FAIL"),
    # M246: the second copy's clusters in use are not gathered, so none is ever lost there.
    ("M246", "tools/fat32.py",
     "            if v and v != 0x0FFFFFF7:\n                in_use_other[fat].add(c)\n",
     "            if False:\n                in_use_other[fat].add(c)\n",
     ["TST-M3-FAT32-TOOL"], "SECURITY: the second FAT copy's lost clusters are counted as none whatever it holds: the host case with a hundred clusters marked there fails, TST-M3-FAT32-TOOL FAIL"),
    # M243: a pin on the first copy is taken without the second's.
    ("M243", "tools/fat32.py",
     "    if (any(pin is not None for pin in lost_pins) and any(pin is None for pin in lost_pins)) \\\n            or (allow_longer is not None and expect_longer is None) or (expect_longer is not None and expect_longer_second is None):\n",
     "    if False:\n",
     ["TST-M3-FAT32-TOOL"], "SECURITY: a case may pin one FAT copy's lost clusters or longer files and leave the other copy unjudged: the host case on the unpaired options fails, TST-M3-FAT32-TOOL FAIL"),
    # M244: every longer file is said to have one cluster too many.
    ("M244", "tools/fat32.py",
     "                    longer.append((name, n - (size + cluster_bytes - 1) // cluster_bytes))\n",
     "                    longer.append((name, 1))\n",
     ["TST-M3-FAT32-TOOL"], "SECURITY: a file two clusters longer than its size is taken for one that is one cluster longer, so two different states meet the same pin: the host case on the two images fails, TST-M3-FAT32-TOOL FAIL"),
    # M245: the walk looks a cluster up in the chain's list again (its cost grows with the square).
    ("M245", "tools/fat32.py",
     "            if c >= img.clusters + 2 or c in seen:\n",
     "            if c >= img.clusters + 2 or c in got:\n",
     ["TST-M3-FAT32-TOOL"], "the walk of a chain costs the square of its length again: the host case on a file of the volume's size runs past its bound, TST-M3-FAT32-TOOL FAIL"),
    # M247..M250 (SECURITY, WP-127, from its red team): M247: the first copy's longer files are
    # compared with the names the second copy shows.
    ("M247", "tools/fat32.py",
     "        if expect_longer is not None and names(longer) != wanted(expect_longer):\n",
     "        if expect_longer is not None and names(longer_o) != wanted(expect_longer):\n",
     ["TST-M3-FAT32-TOOL"], "SECURITY: `--expect-longer` is met by the files that are longer along the second FAT copy, whatever the first holds: the host case with one file longer in each copy alone fails, TST-M3-FAT32-TOOL FAIL"),
    # M248: --allow-longer counts the second copy's longer files.
    ("M248", "tools/fat32.py",
     "        if allow_longer is not None and len(longer) != allow_longer:\n",
     "        if allow_longer is not None and len(longer_o) != allow_longer:\n",
     ["TST-M3-FAT32-TOOL"], "SECURITY: `--allow-longer N` is met by N files longer along the second FAT copy alone: the host case with two such files and none in the first copy fails, TST-M3-FAT32-TOOL FAIL"),
    # M249: the clusters lost in both copies are not compared with the number the case pins.
    ("M249", "tools/fat32.py",
     "        if expect_lost_both is not None and lost_both != expect_lost_both:\n",
     "        if False:\n",
     ["TST-M3-FAT32-TOOL"], "SECURITY: one cluster marked in the first FAT copy alone and another in the second alone pass for one cluster lost in both: the host case on the two images fails, TST-M3-FAT32-TOOL FAIL"),
    # M250: a name the second copy alone reaches is not reported.
    ("M250", "tools/fat32.py",
     "        problems += [f\"FAT{fat}: {name} is reached along this copy only\" for name in sorted(reached_o - reached)]\n",
     "        pass\n",
     ["TST-M3-FAT32-TOOL"], "SECURITY: a directory whose chain is longer in the second FAT copy alone shows a name there that the first copy does not reach, and nothing names it: the host case fails, TST-M3-FAT32-TOOL FAIL"),
    # M251 (SECURITY, WP-127, from its second audit): a name the first copy reaches and the
    # second does not is not reported.
    ("M251", "tools/fat32.py",
     "        problems += [f\"FAT{fat}: {name} is not reached along this copy\" for name in sorted(reached - reached_o)]\n",
     "        pass\n",
     ["TST-M3-FAT32-TOOL"], "SECURITY: a directory whose chain is longer in the first FAT copy alone shows a name there that the second copy does not reach, and nothing names it: the host case fails, TST-M3-FAT32-TOOL FAIL"),
    # M510..M552 (WP-180): the host tool's isolated copy (`derive`) and its judge (`diff`), each
    # killed by a host case of TST-M3-FAT32-TOOL (class Fat32Derive). M510: a destination that
    # exists is replaced by the copy.
    ("M510", "tools/fat32.py",
     '    except OSError as err:\n        print(f"derive: refused: the destination {a.dst} exists or cannot be named: {err}")\n        return 2\n',
     '    except OSError:\n        os.unlink(a.dst)\n        os.link(part, a.dst, follow_symlinks=False)\n',
     ["TST-M3-FAT32-TOOL"], 'SECURITY: `derive` replaces a destination that exists, the source itself under another name included (its own path, another spelling, a hard link, a symbolic link): test_an_existing_destination_is_refused_under_any_name and test_a_destination_that_appears_during_the_derivation_is_not_written fail, TST-M3-FAT32-TOOL FAIL'),
    # M511: a source that fails the check is derived from.
    ("M511", "tools/fat32.py",
     '    if before != 0:\n',
     '    if before > 1:\n',
     ["TST-M3-FAT32-TOOL"], 'SECURITY: `derive` takes a source that fails `check` (two entries with one name, a chain into a free cluster): test_two_entries_with_one_name_are_reported_and_not_derived_from and test_a_source_that_fails_the_check_is_not_derived_from fail, TST-M3-FAT32-TOOL FAIL'),
    # M512: a directory is taken for the file to replace.
    ("M512", "tools/fat32.py",
     '    if hit is None or hit[2][11] & ATTR_DIR:\n',
     '    if hit is None:\n',
     ["TST-M3-FAT32-TOOL"], '`derive` (--remove or --replace) takes a directory for the one file: its chain is freed and what it held is lost, the changed copy fails the check (exit 1 where the refusal is 2): test_a_wrong_file_is_refused_and_no_copy_is_left fails, TST-M3-FAT32-TOOL FAIL'),
    # M513: the removed file's clusters are freed and not zeroed.
    ("M513", "tools/fat32.py",
     '            self.write_cluster(c, b"")\n            self.fat_set(c, 0)\n',
     '            self.fat_set(c, 0)\n',
     ["TST-M3-FAT32-TOOL"], 'SECURITY: the bytes of a removed or replaced file stay in free clusters of the copy: test_remove_frees_and_zeroes_the_file_on_the_copy_alone and test_replace_keeps_the_entry_in_its_place fail, TST-M3-FAT32-TOOL FAIL'),
    # M514: the removed file's clusters are zeroed and stay marked in the FAT.
    ("M514", "tools/fat32.py",
     '            self.fat_set(c, 0)\n',
     '            pass\n',
     ["TST-M3-FAT32-TOOL"], "the clusters of a removed or replaced file stay marked in every FAT copy: the changed copy holds lost clusters and fails the tool's own check, so no copy is made: test_remove_frees_and_zeroes_the_file_on_the_copy_alone fails, TST-M3-FAT32-TOOL FAIL"),
    # M515: two entries with one name in a directory are no finding.
    ("M515", "tools/fat32.py",
     '                if e[:11] in names:\n',
     '                if False:\n',
     ["TST-M3-FAT32-TOOL"], 'SECURITY: `check` says nothing of two entries with one name in a directory, with and without --faulted: test_two_entries_with_one_name_are_reported_and_not_derived_from fails, TST-M3-FAT32-TOOL FAIL'),
    # M516, M517: `diff` keeps one entry a name, the last it met (M516) or the first (M517).
    ("M516", "tools/fat32.py",
     '    count_a, count_b = collections.Counter(lists[0]), collections.Counter(lists[1])\n',
     '    count_a, count_b = (collections.Counter({item[1]: item for item in items}.values()) for items in lists)\n',
     ["TST-M3-FAT32-TOOL"], "SECURITY: `diff` keeps the last of two entries with one name: the first one's bytes changed on the copy are not named among what differs: test_diff_does_not_merge_two_entries_with_one_name fails (changed='first'), TST-M3-FAT32-TOOL FAIL"),
    ("M517", "tools/fat32.py",
     '    count_a, count_b = collections.Counter(lists[0]), collections.Counter(lists[1])\n',
     '    count_a, count_b = (collections.Counter({item[1]: item for item in reversed(items)}.values()) for items in lists)\n',
     ["TST-M3-FAT32-TOOL"], "SECURITY: `diff` keeps the first of two entries with one name: the second one's bytes changed on the copy are not named among what differs: test_diff_does_not_merge_two_entries_with_one_name fails (changed='second'), TST-M3-FAT32-TOOL FAIL"),
    # M518: whatever else differs is no finding.
    ("M518", "tools/fat32.py",
     '    differ = sorted({item[0] + ("/" if item[2] == "dir" else "") for item in (count_a - count_b) + (count_b - count_a) if item[1] != vol_key})\n',
     '    differ = sorted({item[0] + ("/" if item[2] == "dir" else "") for item in (count_a - count_b) + (count_b - count_a) if False})\n',
     ["TST-M3-FAT32-TOOL"], "SECURITY: `diff` passes whatever else differs between the two volumes (another file's bytes, size, attributes or times, a file or a directory more, a file whose clusters the replacement took): test_diff_fails_when_another_file_differs and test_diff_fails_on_a_file_or_a_directory_more fail, with others, TST-M3-FAT32-TOOL FAIL"),
    # M519: a second volume that holds the first's bytes of the file passes for the replaced one.
    ("M519", "tools/fat32.py",
     '    if in_b[0][4:] == in_a[0][4:]:\n',
     '    if False:\n',
     ["TST-M3-FAT32-TOOL"], 'SECURITY: `diff --replaced-by` passes two volumes on which the file holds the same bytes, so a copy on which nothing was replaced is taken for the derived one: test_diff_says_which_way_the_file_went and test_diff_fails_when_the_file_differs_in_attributes_alone fail, TST-M3-FAT32-TOOL FAIL'),
    # M520: the first volume need not hold the file. M522: a directory under the name is taken for it.
    ("M520", "tools/fat32.py",
     '    if len(in_a) != 1 or in_a[0][2] != "file":\n',
     '    if False:\n',
     ["TST-M3-FAT32-TOOL"], 'SECURITY: `diff` does not ask that the first volume hold the file: with the volumes the other way round `--removed` says the second holds it where the first lacks it, and `--replaced-by` ends in a traceback; the wrong pass an emptied directory under the name once made with a free cluster marked bad is refused since `diff` lists the two entries of a directory (a local run): test_diff_says_which_way_the_file_went fails by the words of the line, TST-M3-FAT32-TOOL FAIL'),
    ("M522", "tools/fat32.py",
     '    if len(in_a) != 1 or in_a[0][2] != "file":\n',
     '    if len(in_a) != 1:\n',
     ["TST-M3-FAT32-TOOL"], 'SECURITY: `diff --removed` takes a directory under the given name for the one file; the pair still fails, by the two entries of that directory, which `diff` lists and the other volume lacks, whatever free cluster is marked bad (a local run): test_diff_takes_a_named_directory_for_no_file fails by the words of the line, TST-M3-FAT32-TOOL FAIL'),
    # M521: the attributes and the times are not compared.
    ("M521", "tools/fat32.py",
     '            meta = (e[11:20] + e[22:26]).hex()\n',
     '            meta = ""\n',
     ["TST-M3-FAT32-TOOL"], "SECURITY: `diff` does not compare the attributes and the times of the entries: test_diff_fails_on_another_size_attribute_or_time (what='attribute', what='time') and test_diff_fails_when_the_file_differs_in_attributes_alone fail, TST-M3-FAT32-TOOL FAIL"),
    # M523: the changed copy is not checked. M524: a replacement by the file's own bytes is taken.
    ("M523", "tools/fat32.py",
     '    if after != 0:\n',
     '    if after > 1:\n',
     ["TST-M3-FAT32-TOOL"], "`derive` gives the destination's name to a changed copy that fails the check: test_a_copy_that_fails_the_check_is_not_left fails, TST-M3-FAT32-TOOL FAIL"),
    ("M524", "tools/fat32.py",
     '    if data is not None and data == old:\n',
     '    if False:\n',
     ["TST-M3-FAT32-TOOL"], "`derive --replace` by the file's own bytes makes a copy that is the source: test_a_replacement_by_the_files_own_bytes_is_refused fails, TST-M3-FAT32-TOOL FAIL"),
    # M525: a path is walked through a file as through a directory.
    ("M525", "tools/fat32.py",
     '                if r is None or not r[1][11] & ATTR_DIR:\n',
     '                if r is None:\n',
     ["TST-M3-FAT32-TOOL"], "SECURITY: `derive` reads a file's bytes as a directory when a path goes through it, and frees the chain an entry found there names: test_a_file_is_not_walked_as_a_directory fails, TST-M3-FAT32-TOOL FAIL"),
    # M526: the free clusters are not counted before the first is written.
    ("M526", "tools/fat32.py",
     '        if len(free) < need:\n            raise RuntimeError("disk full")\n',
     '',
     ["TST-M3-FAT32-TOOL"], "a replacement the volume cannot hold is written as far as the free clusters go and ends in an error with no word of the tool's: test_a_replacement_the_volume_cannot_hold_leaves_no_copy fails, TST-M3-FAT32-TOOL FAIL"),
    # M527: the file is known by how its name reads, not by its bytes.
    ("M527", "tools/fat32.py",
     '    in_a, in_b = ([item for item in items if item[1] == vol_key] for items in lists)\n',
     '    in_a, in_b = ([item for item in items if item[0] == vol] for items in lists)\n',
     ["TST-M3-FAT32-TOOL"], "SECURITY: `diff` takes an entry whose raw name only reads as the file's (a control character where a space pads it) for the file, which no reader of the volume finds under that name: test_diff_knows_a_name_by_its_bytes_and_not_by_how_it_reads fails, TST-M3-FAT32-TOOL FAIL"),
    # M528: the boot sectors are not compared. M529: nor the lengths. M530: nor is either volume checked.
    ("M528", "tools/fat32.py",
     '    if boots[0] != boots[1]:\n',
     '    if False:\n',
     ["TST-M3-FAT32-TOOL"], 'SECURITY: `diff` passes a copy with another boot sector, sound in itself: test_diff_fails_on_another_boot_sector_or_length fails, TST-M3-FAT32-TOOL FAIL'),
    ("M529", "tools/fat32.py",
     '    if lengths[0] != lengths[1]:\n',
     '    if False:\n',
     ["TST-M3-FAT32-TOOL"], 'SECURITY: `diff` passes a copy of another length whose every counted sector is the same: test_diff_fails_on_another_boot_sector_or_length fails, TST-M3-FAT32-TOOL FAIL'),
    ("M530", "tools/fat32.py",
     '                if check_image(img, argparse.Namespace()) != 0:\n',
     '                if False:\n',
     ["TST-M3-FAT32-TOOL"], 'SECURITY: `diff` passes a copy that fails `check` where nothing else it compares differs (a second FAT copy that marks a cluster the first holds free): test_diff_fails_on_a_copy_that_fails_the_check fails, TST-M3-FAT32-TOOL FAIL'),
    # M531: bytes after a directory's end mark are no finding.
    ("M531", "tools/fat32.py",
     '                findings += [f"bytes after the end mark of {d} on {side}" for d in stray]\n',
     '                pass\n',
     ["TST-M3-FAT32-TOOL"], "SECURITY: `diff --removed` passes a copy that holds an entry of the file's name after its directory's end mark, which the next entry made there uncovers: test_diff_fails_on_bytes_after_a_directorys_end_mark fails, TST-M3-FAT32-TOOL FAIL"),
    # M532: the file's attributes and times on the second volume are not asked. M533: nor its bytes.
    ("M532", "tools/fat32.py",
     '    if in_b[0][3] != in_a[0][3]:\n',
     '    if False:\n',
     ["TST-M3-FAT32-TOOL"], 'SECURITY: `diff --replaced-by` passes the replacement under other attributes or times than the file had: test_diff_fails_when_the_file_differs_in_attributes_alone fails, TST-M3-FAT32-TOOL FAIL'),
    ("M533", "tools/fat32.py",
     '    if in_b[0][4:] != want:\n',
     '    if False:\n',
     ["TST-M3-FAT32-TOOL"], 'SECURITY: `diff --replaced-by FILE` passes other bytes under the name that take as many clusters as FILE: test_diff_says_which_way_the_file_went fails (the replacement wrong.bin), TST-M3-FAT32-TOOL FAIL'),
    # M534: what the destination names after the link is not compared with the working file.
    ("M534", "tools/fat32.py",
     '    if not os.path.samestat(os.lstat(a.dst), os.fstat(out.fileno())):\n',
     '    if False:\n',
     ["TST-M3-FAT32-TOOL"], "SECURITY: `derive` reports a copy made when the destination's name reaches another file, the source itself here, because the working name was given to it meanwhile: test_a_working_file_swapped_for_the_source_is_not_given_as_the_copy fails, TST-M3-FAT32-TOOL FAIL"),
    # M535: `--removed` does not ask that the file be gone.
    ("M535", "tools/fat32.py",
     '        return f"B holds {len(in_b)} entries of {vol} where it was to be removed: {shown(in_b)}" if in_b else None\n',
     '        return None\n',
     ["TST-M3-FAT32-TOOL"], '`diff --removed` does not say that the second volume still holds the file; the order of the entries (M537) and the free clusters (M536) still fail such a volume, so the verdict is the same and the words of the line alone differ: test_diff_says_which_way_the_file_went fails by the words of the line, TST-M3-FAT32-TOOL FAIL'),
    # M536: the free clusters are not compared with what the change leaves. M537: nor the order of the entries.
    ("M536", "tools/fat32.py",
     '        if frees[1] != left:\n',
     '        if False:\n',
     ["TST-M3-FAT32-TOOL"], 'SECURITY: `diff` passes a sound copy on which free clusters were marked bad, so a writer finds less room than on the first volume, or none: test_diff_fails_on_free_clusters_taken_from_the_copy fails, TST-M3-FAT32-TOOL FAIL'),
    ("M537", "tools/fat32.py",
     '        if [item[1] for item in lists[0] if want is not None or item[1] != vol_key] != [item[1] for item in lists[1]]:\n',
     '        if False:\n',
     ["TST-M3-FAT32-TOOL"], "SECURITY: `diff` passes a copy whose entries lie in another order, the replaced file's entry in another place: test_diff_fails_on_another_order_of_entries fails, TST-M3-FAT32-TOOL FAIL"),
    # M538: a name is upper-cased before it is asked to be ASCII.
    ("M538", "tools/fat32.py",
     '    if not name.isascii():\n        raise ValueError(f"not an 8.3 name: {name}")\n',
     '',
     ["TST-M3-FAT32-TOOL"], 'SECURITY: a letter that upper-cases to an ASCII one is taken for it, so `derive` and `diff` act on another name than the one given: test_a_name_that_is_not_ascii_is_no_name fails, TST-M3-FAT32-TOOL FAIL'),
    # M539: an image with a second name is judged like any.
    ("M539", "tools/fat32.py",
     '                if os.fstat(f.fileno()).st_nlink != 1:\n',
     '                if False:\n',
     ["TST-M3-FAT32-TOOL"], 'SECURITY: `diff` passes a copy that has a second name, through which it can be changed after it was judged: test_diff_fails_on_an_image_with_another_name fails, TST-M3-FAT32-TOOL FAIL'),
    # M540: the second entry of a name is not walked, so its clusters are called lost as well.
    ("M540", "tools/fat32.py",
     '                    strict.append(f"{name}: a second entry of this name in its directory")\n',
     '                    strict.append(f"{name}: a second entry of this name in its directory")\n                    continue\n',
     ["TST-M3-FAT32-TOOL"], '`check` calls the clusters of a second entry of a name lost, and counts them among the lost clusters a faulted case pins: test_two_entries_with_one_name_are_reported_and_not_derived_from fails, TST-M3-FAT32-TOOL FAIL'),
    # M541..M550 (WP-180, after the red team of the close lines, 2026-11-23): an entry the walk passes
    # over is a problem `check` names unless it is the root's one label or a directory's `.` or `..`
    # in its place (a long name: M541 to M543; a dot name: M545, M547, M548; the volume bit: M546, M549, M550), so `derive` refuses such a source and `diff` fails for either image
    # that holds one. M541: the finding is gone, and a long name passes as it did before.
    ("M541", "tools/fat32.py",
     "                        strict.append(f\"{path or '/'}: a long-name entry, which no reader of 8.3 names sees\")\n",
     "                        pass\n",
     ["TST-M3-FAT32-TOOL"], "SECURITY: `check` passes a volume that holds a long-name entry, so `derive` takes it for a source and `diff` passes a copy in which a long name gives another file the name of the removed one: test_a_long_name_entry_is_a_problem_check_names fails, TST-M3-FAT32-TOOL FAIL"),
    # M542: the attribute is compared whole, so the two bits above the mask hide a long name.
    ("M542", "tools/fat32.py",
     "                if (e[11] & 0x3F) == ATTR_LFN:\n",
     "                if e[11] == ATTR_LFN:\n",
     ["TST-M3-FAT32-TOOL"], "SECURITY: a root entry that is the label in all but its attribute, a long name's with a bit above the mask (0x4F), is taken for the label and the volume passes `check`; anywhere else such an entry is still named, under the volume bit and not as a long name: test_an_entry_passed_over_is_the_label_or_one_of_a_directorys_two fails, TST-M3-FAT32-TOOL FAIL"),
    # M543: a deleted long-name entry is called a problem as a live one is.
    ("M543", "tools/fat32.py",
     "                if e[0] == 0xE5:\n                    continue\n                if (e[11] & 0x3F) == ATTR_LFN:\n",
     "                if e[0] == 0xE5 and (e[11] & 0x3F) != ATTR_LFN:\n                    continue\n                if (e[11] & 0x3F) == ATTR_LFN:\n",
     ["TST-M3-FAT32-TOOL"], "a deleted long-name entry, which no reader reads, is called a problem: test_a_deleted_long_name_entry_is_no_problem fails, TST-M3-FAT32-TOOL FAIL"),
    # M544: an interrupt after the link ends the process before the working name is removed.
    ("M544", "tools/fat32.py",
     "            return derive_into(out, part, a, vol, data)\n        finally:\n",
     "            return derive_into(out, part, a, vol, data)\n        except KeyboardInterrupt:\n            os._exit(130)\n        finally:\n",
     ["TST-M3-FAT32-TOOL"], "an interrupt after the link ends `derive` with no clean-up, and the finished copy stands under two names: test_an_interrupt_after_the_link_leaves_the_finished_copy_alone fails, TST-M3-FAT32-TOOL FAIL"),
    # M545: every name that begins with a dot is passed over, as the two of a directory are.
    ("M545", "tools/fat32.py",
     "                    if not (parent is not None and e[11] & ATTR_DIR and own):\n",
     "                    if False:\n",
     ["TST-M3-FAT32-TOOL"], "SECURITY: `check` passes a volume on which a name that begins with a dot gives a reader that lists it a file this tool and the kernel pass over, so `derive` takes it for a source and `diff` passes such a copy: test_a_name_that_begins_with_a_dot_is_a_problem_check_names fails, TST-M3-FAT32-TOOL FAIL"),
    # M546: every entry under the volume bit is passed over, as the root's one label is.
    ("M546", "tools/fat32.py",
     "                    if parent is None and not labelled and not e[11] & ATTR_DIR and e[:11] == img.label_raw and img.entry_cluster(e) == 0 and e[28:32] == bytes(4):\n",
     "                    if True:\n",
     ["TST-M3-FAT32-TOOL"], "SECURITY: `check` passes a volume on which an entry under the volume bit sits on a live chain, which a checker that reads it as a file calls shared, so `derive` takes it for a source and `diff` passes such a copy: test_an_entry_passed_over_is_the_label_or_one_of_a_directorys_two fails, TST-M3-FAT32-TOOL FAIL"),
    # M547: what the second entry of a directory holds is not compared with the directory above.
    ("M547", "tools/fat32.py",
     '                           or e[:11] == b"..         " and slot == 1 and img.entry_cluster(e) == parent)\n',
     '                           or e[:11] == b"..         " and slot == 1)\n',
     ["TST-M3-FAT32-TOOL"], "SECURITY: a `..` that names another cluster than the directory above, a live chain included, is passed over unread and unclaimed: test_an_entry_passed_over_is_the_label_or_one_of_a_directorys_two fails, TST-M3-FAT32-TOOL FAIL"),
    # M548: what the first entry of a directory holds is not compared with the directory itself.
    ("M548", "tools/fat32.py",
     '                    own = (e[:11] == b".          " and slot == 0 and img.entry_cluster(e) == first\n',
     '                    own = (e[:11] == b".          " and slot == 0\n',
     ["TST-M3-FAT32-TOOL"], "SECURITY: a `.` that names another cluster than its directory, a live chain included, is passed over unread and unclaimed: test_an_entry_passed_over_is_the_label_or_one_of_a_directorys_two fails, TST-M3-FAT32-TOOL FAIL"),
    # M549: the root's label may hold a chain and a size.
    ("M549", "tools/fat32.py",
     " and img.entry_cluster(e) == 0 and e[28:32] == bytes(4):\n",
     ":\n",
     ["TST-M3-FAT32-TOOL"], "SECURITY: the root's label on a live chain, or with a size, is passed over unread and unclaimed: test_an_entry_passed_over_is_the_label_or_one_of_a_directorys_two fails, TST-M3-FAT32-TOOL FAIL"),
    # M550: the label's name is not held to the boot sector's, which is all `diff` compares of it.
    ("M550", "tools/fat32.py",
     " and e[:11] == img.label_raw",
     "",
     ["TST-M3-FAT32-TOOL"], "SECURITY: a copy whose root label names the volume otherwise than its boot sector passes `check`, and `diff` passes it though another reader shows another label than the first image has: test_an_entry_passed_over_is_the_label_or_one_of_a_directorys_two fails, TST-M3-FAT32-TOOL FAIL"),
    # M551, M552 (WP-180, after the third audit of the close lines): what `check` passes over, and
    # a directory's size field, `diff` compares. M551: the three entries are not listed again.
    ("M551", "tools/fat32.py",
     '                out.append((f"{path}/({display_name(e[:11])})", f"{raw}/({e[:11].hex()})", "passed over", bytes(e).hex(), 0, ""))\n',
     "                pass\n",
     ["TST-M3-FAT32-TOOL"], "SECURITY: `diff` passes a copy whose label entry, or a directory's `.` or `..`, is gone, moved or changed, where another reader shows no label for one the first image has: test_diff_fails_when_the_label_or_a_directorys_two_change fails, TST-M3-FAT32-TOOL FAIL"),
    # M552: a directory's size field is taken for nothing, as before.
    ("M552", "tools/fat32.py",
     '                out.append((name, key, "dir", meta, struct.unpack_from("<I", e, 28)[0], ""))\n',
     '                out.append((name, key, "dir", meta, 0, ""))\n',
     ["TST-M3-FAT32-TOOL"], "SECURITY: `diff` passes a copy in which a directory's entry holds a size: test_diff_fails_when_a_directorys_size_field_changes fails, TST-M3-FAT32-TOOL FAIL"),
    # M553..M558 (WP-180, the owner's decision of 2026-11-27, evidence first): the assertion groups
    # of class Fat32Derive that no mutant reached. M553: the refusal of a destination that exists
    # first rewrites it under its name as a new file of the bytes it showed (empty when unreadable).
    ("M553", "tools/fat32.py",
     '    except OSError as err:\n        print(f"derive: refused: the destination {a.dst} exists or cannot be named: {err}")\n        return 2\n',
     '    except OSError as err:\n        try:\n            with open(a.dst, "rb") as f:\n                shown = f.read()\n        except OSError:\n            shown = b""\n        os.unlink(a.dst)\n        with open(a.dst, "wb") as f:\n            f.write(shown)\n        print(f"derive: refused: the destination {a.dst} exists or cannot be named: {err}")\n        return 2\n',
     ["TST-M3-FAT32-TOOL"], "SECURITY: `derive` refuses a destination that exists in its own words, exit 2, the source unchanged, but leaves in its place a new file of the bytes it showed: a hard link is no longer the source's second name, a symbolic link no longer a link, a link to nowhere no longer a link: test_an_existing_destination_is_refused_under_any_name fails (what='a hard link to the source', 'a symbolic link to the source'; what='a link to nowhere' by an error at its readlink, the link being a file now), and so does test_a_destination_that_appears_during_the_derivation_is_not_written, by the same error, TST-M3-FAT32-TOOL FAIL"),
    # M554: the refusal empties a destination that is a file of its own (no link, one name, not the source).
    ("M554", "tools/fat32.py",
     '    except OSError as err:\n        print(f"derive: refused: the destination {a.dst} exists or cannot be named: {err}")\n        return 2\n',
     '    except OSError as err:\n        if os.path.isfile(a.dst) and not os.path.islink(a.dst) and os.stat(a.dst).st_nlink == 1 and not os.path.samefile(a.dst, a.src):\n            open(a.dst, "wb").close()\n        print(f"derive: refused: the destination {a.dst} exists or cannot be named: {err}")\n        return 2\n',
     ["TST-M3-FAT32-TOOL"], "SECURITY: `derive` refuses a destination that is a file of its own in its own words, exit 2, the source unchanged, and empties it: test_an_existing_destination_is_refused_under_any_name fails (what='a file of its own'), TST-M3-FAT32-TOOL FAIL"),
    # M555: the host file of a replacement is emptied once it is read.
    ("M555", "tools/fat32.py",
     '        with open(host, "rb") as f:\n            data = f.read()\n',
     '        with open(host, "r+b") as f:\n            data = f.read()\n            f.truncate(0)\n',
     ["TST-M3-FAT32-TOOL"], "`derive --replace VOL=FILE` empties FILE once it has read it: test_an_existing_destination_is_refused_under_any_name fails (what='a symbolic link to the source', by the bytes of the file it named), and six other cases fail where a later `diff --replaced-by FILE` reads the emptied file, test_diff_passes_for_the_one_file_alone (what='the replacement') among them, TST-M3-FAT32-TOOL FAIL"),
    # M556: `diff`'s passing line names no images.
    ("M556", "tools/fat32.py",
     '; images A sha256={digests[0]} B sha256={digests[1]}")\n',
     '")\n',
     ["TST-M3-FAT32-TOOL"], "`diff`'s passing line names neither image by its sha256, the verdict the same: test_diff_passes_for_the_one_file_alone fails by the words of the line (what='the removal', 'the replacement'), TST-M3-FAT32-TOOL FAIL"),
    # M557: a boot sector of no sectors a cluster is taken.
    ("M557", "tools/fat32.py",
     '        if len(b) < SECTOR or b[13] == 0:\n',
     '        if len(b) < SECTOR:\n',
     ["TST-M3-FAT32-TOOL"], "a boot sector of no sectors a cluster is taken for a FAT32 one, and `diff` and `derive` end in a traceback where the refusal was to be: test_diff_passes_for_the_one_file_alone fails (what='no sectors a cluster'), TST-M3-FAT32-TOOL FAIL"),
    # M558: a destination with no directory ends `derive` in a traceback.
    ("M558", "tools/fat32.py",
     '    except OSError as err:\n        print(f"derive: refused: no working file beside the destination {a.dst}: {err}")\n        return 2\n',
     '    except OSError:\n        raise\n',
     ["TST-M3-FAT32-TOOL"], "`derive` to a destination with no directory ends in a traceback, exit 1, where the refusal was to be: test_a_destination_with_no_directory_is_refused fails, TST-M3-FAT32-TOOL FAIL"),
    # M559..M562 (WP-180, evidence first, second step): the late assertions the six above leave
    # unreached. M559: the line names a file by its kind and bytes, not its size.
    ("M559", "tools/fat32.py",
     'return ", ".join(f"{item[2]} size={item[4]} sha256=',
     'return ", ".join(f"{item[2]} sha256=',
     ["TST-M3-FAT32-TOOL"], "`diff`'s line names the file on each image without its size, the verdict the same: test_diff_passes_for_the_one_file_alone fails by the words of the line (what='the removal' at `A file size=`, what='the replacement' at `B file size=`), TST-M3-FAT32-TOOL FAIL"),
    # M560: the first image is not checked, the second still is.
    ("M560", "tools/fat32.py",
     '                if check_image(img, argparse.Namespace()) != 0:\n',
     '                if side == "B" and check_image(img, argparse.Namespace()) != 0:\n',
     ["TST-M3-FAT32-TOOL"], "SECURITY: `diff` does not check the first image, so a first volume that holds an entry the walk passes over, or fails the check otherwise, is judged as a sound one; where the second lacks that entry the pair still fails by what differs, so the words of the line alone differ: test_an_image_with_a_dot_name_is_neither_derived_from_nor_passed fails by the words (`A fails the check`), with the volume-bit and the long-name cases, TST-M3-FAT32-TOOL FAIL"),
    # M561: the free-cluster finding names no numbers.
    ("M561", "tools/fat32.py",
     'findings.append(f"B has {frees[1]} free clusters where the change leaves {left}")',
     'findings.append("B has other free clusters than the change leaves")',
     ["TST-M3-FAT32-TOOL"], "`diff`'s finding on the free clusters names neither count, the verdict the same: test_diff_fails_on_free_clusters_taken_from_the_copy and test_diff_fails_on_a_copy_that_fails_the_check (what='the first FAT copy alone') fail by the words of the line, TST-M3-FAT32-TOOL FAIL"),
    # M562: the findings are no part of the verdict; what differs alone fails a pair.
    ("M562", "tools/fat32.py",
     '    if findings or differ:\n',
     '    if differ:\n',
     ["TST-M3-FAT32-TOOL"], "SECURITY: `diff` passes a pair whose findings alone tell them apart (a copy that fails the check, another boot sector or length, a second name, entries in another order, free clusters taken, bytes after an end mark, the wrong change of the file): test_diff_fails_on_a_copy_that_fails_the_check fails by the verdict (what='the first FAT copy alone', what='the second FAT copy alone'), with twenty-two other failures, TST-M3-FAT32-TOOL FAIL"),
    # M212, M213 (SECURITY, WP-118): the exact numbers a fault case gives the host checker.
    # M212: any number of chains longer than their size is accepted once the case allows some.
    ("M212", "tools/fat32.py",
     "        if allow_longer is not None and len(longer) != allow_longer:\n",
     "        if False:\n",
     ["TST-M3-FAT32-TOOL"], "SECURITY: `check --faulted --allow-longer N` accepts an image with another number of chains longer than their size: the host case on the longer chain fails, TST-M3-FAT32-TOOL FAIL"),
    # M213: the number of lost clusters a case expects is no longer compared.
    ("M213", "tools/fat32.py",
     "    if expect_lost is not None and lost != expect_lost:\n",
     "    if False:\n",
     ["TST-M3-FAT32-TOOL"], "SECURITY: `check --faulted --expect-lost K` accepts an image with another number of lost clusters: the host case on the lost cluster fails, TST-M3-FAT32-TOOL FAIL"),
    # M210, M211 (SECURITY, WP-118, files.md v1.6, ADR-0014 item 7): a failed write leaves the
    # shared node equal to the stored entry. M210: the node takes the new entry before it is stored.
    ("M210", "kernel/src/fs/fat32.rs",
     "        self.store_entry(&staged)?;\n        *file = staged;\n        Ok(done)",
     "        *file = staged;\n        self.store_entry(&staged)?;\n        Ok(done)",
     ["TST-M3-FAT32-FAULT-WRITE"], "SECURITY: a write whose entry write is refused leaves the node of every open ahead of the stored entry, and the same open reads bytes the name does not hold: the sweeps' lines carry node_differs and ghost that are not 0, TST-M3-FAT32-FAULT-WRITE FAIL"),
    # M211: a new file's node takes its first cluster as soon as it is allocated.
    ("M211", "kernel/src/fs/fat32.rs",
     "            staged.first = self.alloc_cluster()?;\n",
     "            staged.first = self.alloc_cluster()?;\n            file.first = staged.first;\n",
     ["TST-M3-FAT32-FAULT-WRITE"], "SECURITY: a write to a new file that fails after its first allocation leaves the node with a first cluster the stored entry does not have: the first sweep's line carries node_differs that is not 0, TST-M3-FAT32-FAULT-WRITE FAIL"),
    # M208, M209 (SECURITY, WP-105): the host image check is the judge of the fault cases; these
    # blind it. M208: two names on one cluster are no longer reported.
    ("M208", "tools/fat32.py",
     "            if c in owner:\n                strict.append(f\"{name} and {owner[c]} share cluster {c}\")\n                break",
     "            if c in owner:\n                break",
     ["TST-M3-FAT32-TOOL"], "SECURITY: `check` no longer names two names on one cluster: two directories on one cluster pass `check --faulted` (exit 0; without --faulted the lost cluster still fails it), and for files the cut chain is still refused as shorter than its size but the named finding is gone: the host cases on shared clusters fail, TST-M3-FAT32-TOOL FAIL"),
    # M209: a chain that runs into a free cluster is no longer reported.
    ("M209", "tools/fat32.py",
     "            if v == 0:\n                strict.append(f\"{name}: cluster {c} of its chain is free\")\n                break",
     "            if v == 0:\n                break",
     ["TST-M3-FAT32-TOOL"], "SECURITY: `check` no longer names a chain that runs into a free cluster: a directory on a freed cluster passes `check --faulted` (exit 0; without --faulted the lost cluster still fails it), and for files the cut chain is still refused as shorter than its size but the named finding is gone: the host cases on a free cluster in a chain fail, TST-M3-FAT32-TOOL FAIL"),
]

def stage_of(mid: str) -> str:
    """M01..M29 belong to the M2 gate (TST-M2-MUTANTS), M30..M49 to the M3 gate (TST-M3-MUTANTS),
    M50..M81 to the M4 gate (TST-M4-MUTANTS), M82..M129 to the M5 gate (TST-M5-MUTANTS, WP-38),
    M130.. to the M6 gate (TST-M6-MUTANTS, WP-90). Every stage returned here must have a gate
    suite in tools/project.py HOST_SUITES run by mutants.yml (TST-M0-005 GateMapping)."""
    n = int(mid[1:])
    return "M2" if n < 30 else ("M3" if n < 50 else ("M4" if n < 82 else ("M5" if n < 130 else "M6")))


# The M5 mutants that undo a security fix of the pre-gate review (WP-43) or of WP-41: the gate
# fails if any of them survives, whatever the kill ratio (the review's rule 1 of 2026-10-27).
# M122 (kill authority, syscall.md v1.11 §5), M126 (a dead compositor's pixels left on the
# frame, display.md v1.5) and M129 (a wedged service never killed nor restarted, services.md
# v1.7) undo protections of the same rank.
SECURITY = {"M82", "M83", "M84", "M85", "M86", "M87", "M88", "M89", "M90", "M91",
            "M95", "M96", "M98", "M99", "M100", "M101", "M105", "M106", "M107", "M112",
            "M122", "M126", "M129",
            # M6 (WP-45): the boot-mode gate (boot.md v1.1): without the hypervisor bit no fw_cfg
            # read (M130), only the key 1 selects the self-test (M131), and an interactive boot
            # never takes the self-test exit (M132).
            "M130", "M131", "M132",
            # M6 (WP-64, WP-73): a restarted session purges the lost one's windows (session.md v1.7,
            # M135); auth revokes the tokens of a lost session client (auth.md v1.2, M137).
            "M135", "M137",
            # M6 (WP-67): displayd's start-up hold fails closed on a LIST failure (display.md
            # v1.12): a fail-open hold lets keys reach a window before the session unlocks.
            "M147",
            # M6 (WP-64): the purge fails closed when the listing cannot be read (session.md v1.7).
            "M150",
            # M6 (WP-46): jobs (syscall.md v1.13 §5): WRITE gates every job call (M151), a child
            # inherits the caller's job so job_kill reaches what a member starts (M152), and no
            # process enters a killed job (M153).
            "M151", "M152", "M153",
            # M6 (WP-68): the manifest is read whole or refused (services.md v1.13, M157) and LOAD
            # reads only under /SYSTEM/ (M159). M158 (MANIFEST_IO) is not SECURITY.
            "M157", "M159",
            # M6 (WP-78): the config WRITE scope at the authority layer (files.md v1.4, M162-M164).
            "M162", "M163", "M164",
            # M6 (WP-49): libui menus (ui.md v1.6 §3.6): a disabled menu item is never chosen
            # (M168).
            "M168",
            # M6 (WP-80): libui confirm (ui.md v1.7 §3.7): Esc answers Cancel, never consent (M171).
            "M171",
            # M6 (WP-50 50a): the list view (ui.md v1.8 §3.8): a selection is by row id (M176),
            # typing never activates (M177), a denial is never shown as empty (M179), and bidi
            # controls in a cell are shown, never obeyed (M180).
            "M176", "M177", "M179", "M180",
            # M6 tooling (WP-82, WP-83): the console-transcript forbidden check (M174), adopt-native's
            # attempt and identity checks (M185, M186) and the merge job's guards (M187-M190).
            "M174", "M185", "M186", "M187", "M188", "M189", "M190",
            # M6 (WP-94): a described value never forges an attribute or a second line (M193).
            "M193",
            # M6 (WP-84): a failed manager always stops the interactive boot visibly (M172) and
            # the halt code says what happened (M173).
            "M172", "M173",
            # M6 (WP-99): a wait's deadline is kept beside a spinning thread, so the LOAD budget
            # holds against a manager that never blocks (M194).
            "M194",
            # M6 (WP-100): the registry parser refuses the reserved ids (apps.md v1 §3, M198).
            "M198",
            # M6 (WP-97): a window title cannot forge the compositor's narrator line
            # (display.md v1.14): in the focus line (M199) and in the resize line (M200).
            "M199", "M200",
            # M6 (WP-104): a disk request that timed out stops the device (ADR-0013 decision 9):
            # the next requests are refused (M201), a refused write leaves the shared buffer
            # alone (M202), a failed read hands nothing to its caller (M203) and a refused
            # request is not published first (M204).
            "M201", "M202", "M203", "M204",
            # M6 (WP-105): delete and truncate write the directory entry before they free the
            # chain (files.md v1.5): no name points at a freed cluster (M205, M206) and the
            # shared node follows the stored entry (M207).
            "M205", "M206", "M207",
            # M6 tooling (WP-105): the host image check that judges the fault cases still sees
            # shared clusters (M208) and a chain that runs into a free cluster (M209).
            "M208", "M209",
            # M6 (WP-118): a failed write leaves the shared node equal to the stored entry
            # (files.md v1.6): the node follows the stored entry (M210) and takes no cluster
            # before it (M211).
            "M210", "M211",
            # M6 tooling (WP-118): the host checker compares the exact numbers a fault case
            # gives it: chains longer than their size (M212) and lost clusters (M213).
            "M212", "M213",
            # M6 (WP-121): a write the volume cannot hold whole changes nothing (files.md v1.7):
            # the call asks for its clusters (M214), counts them rounded up (M215), is not let
            # through one short (M216), asks only for the ones the file lacks (M217) and counts
            # the ones it has along the chain (M218).
            "M214", "M215", "M216", "M217", "M218",
            # M6 (WP-120): the FAT copy the kernel reads is written last (files.md v1.8).
            "M219",
            # M6 (WP-117): the file system stops with the disk (files.md v1.9): fs::with asks
            # (M220), vfs::seek asks (M221) before it moves anything (M223), vfs::write answers
            # nothing from the node (M222) and the driver sets the flag they read (M224).
            "M220", "M221", "M222", "M223", "M224",
            # the system-call layer asks first for the eight calls of the files contract (M225).
            "M225",
            # M6 tooling (WP-126): the host image check names an entry with no cluster (M226,
            # M232), a directory's 0 too (M227, M236) but not an empty file's (M231), the
            # reserved value and a number past the volume in a chain (M228, M238), scans every
            # FAT copy (M229, M230, M235, M237) and
            # does both in plain mode as with --faulted (M233, M234).
            "M226", "M227", "M228", "M229", "M230", "M231", "M232", "M233", "M234", "M235", "M236", "M237", "M238",
            # M6 tooling (WP-127): the checker names the longer files (M239, M244), judges the second
            # FAT copy (M240, M241, M242, M246) and refuses a pin on the first without it (M243).
            "M239", "M240", "M241", "M242", "M243", "M244", "M246",
            # from WP-127's red team: each copy's longer files are its own (M247, M248), the clusters lost
            # in both copies are pinned (M249), a name along one copy only is named (M250, M251).
            "M247", "M248", "M249", "M250", "M251",
            # M6 tooling (WP-180): the isolated copy never takes a name that exists (M510) nor gives one to
            # another file (M534), takes a sound source alone (M511, M525) and leaves no byte of the
            # removed file (M513); `check` names two entries with one name (M515); `diff` passes only
            # for the one named change of the one file, known by its bytes, between two sound volumes
            # of one boot sector, length and name, with the entries in their order and the room the
            # change leaves (M516 to M522, M527 to M533, M536, M537, M539); a name is ASCII (M538); a
            # volume that holds a long-name entry, under the mask of its attribute, fails `check` and
            # so is neither derived from nor passed by `diff` (M541, M542), and so does one that holds
            # another entry the walk passes over than the root's one label and a directory's `.` and
            # `..` in their places, each holding nothing of its own (M545 to M550); `diff` compares those
            # three as they stand and a directory's size field (M551, M552).
            "M510", "M511", "M513", "M515", "M516", "M517", "M518", "M519", "M520", "M521", "M522", "M525",
            "M527", "M528", "M529", "M530", "M531", "M532", "M533", "M534", "M536", "M537", "M538", "M539",
            "M541", "M542", "M545", "M546", "M547", "M548", "M549", "M550", "M551", "M552",
            # M6 tooling (WP-180, evidence first): the refusal of a destination that exists leaves
            # what was there as it was: a link is not rewritten as a file (M553), a file of its own
            # is not emptied (M554).
            "M553", "M554",
            # `diff` judges both images by the check (M560) and fails a pair on any finding (M562).
            "M560", "M562",
            # M6 (WP-124): a FAT write stops at its first refused write (M252, M253), and the hook
            # that shows it refuses one write alone (M254).
            "M252", "M253", "M254",
            # from WP-124's red team: the whole call stops at the refused write: no write after
            # it (M255), no swallowed FSInfo refusal (M256), no second try (M257).
            "M255", "M256", "M257",
            # M6 (WP-131): a write stops at its first refused disk write: the zeroing (M258),
            # the data (M259), and no write after the refused one (M260).
            "M258", "M259", "M260",
            # M6 (WP-133): a create that grows its directory stops at its first refused disk
            # write: the link of the directory's tail (M261) and the entry (M263). M262, the
            # order of those two writes, is not a security mutant.
            "M261", "M263",
            # from WP-133's red team: a new cluster is zeroed where it is, not beside it (M264).
            "M264",
            # M6 (WP-134): no disk write is asked for between a refused write of a growth and
            # the error (M265).
            "M265",
            # from WP-134's red team: the hook refuses one write alone for every N (M266), and a
            # refused zeroing is answered before any further write (M267).
            "M266", "M267",
            # from WP-138's red team: the second FAT copy does not link a directory's tail to a
            # new cluster before that cluster is zeroed (M268).
            "M268",
            # WP-106 (RSK-027): the mount's bounds on a boot sector, in 64 bits (M270-M272).
            "M270", "M271", "M272",
            # from WP-106's audit and red team: the FAT holds the two reserved entries too (M273),
            # and the mount judges against its own device's capacity (M274).
            "M273", "M274",
            # from WP-106's close audit: the FAT's size in bytes in 64 bits (M275).
            "M275",
            # WP-147 (RSK-033): a write call on a stored first cluster of 1 is refused before any
            # disk write (M276). M277, the end's test, only changes the empty write's answer.
            "M276",
            # WP-149 (RSK-040, K-3): a mapping for writing needs READ too (M281).
            "M281",
            # WP-98: the merge of the gate's shards judges the union of this run's reports alone
            # (M290, M291, M292), and two new runs of one test id are never adopted or imported
            # (M296, M297).
            "M290", "M291", "M292", "M296", "M297", "M299",
            # L-021 (WP-152): no survivor hidden behind a later entry (M289), no union that skips
            # a mutant, a SECURITY one included (M293).
            "M289", "M293",
            # WP-152: the gate's merge job never runs in a cancelled run (M302).
            "M302",
            # WP-95 (the audit the owner ordered, 2026-11-16): nine authority checks of M3 and M4,
            # outside the set until then: channel_write's WRITE right (M34), token minting (M53),
            # svcmgr's hand-over to auth and its connect rule (M62, M67), authd's password, attempt
            # limit and LOGOUT revocation (M68, M69, M70), configd's device-store authorization
            # (M73) and netd's no-internet policy (M77).
            "M34", "M53", "M62", "M67", "M68", "M69", "M70", "M73", "M77",
            # WP-107 (RSK-028): configd closes the handle every request carried, at one exit,
            # a replay's and one whose reply cannot be written included (config.md v1.3, M323).
            "M323",
            # WP-156 (RSK-028): the manager closes the client end of a connection whose reply
            # to the requesting service it could not write (services.md v1.13 note, M324).
            "M324",
            # WP-157 (RSK-028): configd creates a user store only for a token that may modify it
            # (M325) and never for a subscriber, which shows none (M326; config.md v1.4); a loaded
            # user store is modified by its own uid's token or ADMIN alone (M328).
            "M325", "M328",
            # WP-108 (RSK-028): netd frees a client's sockets and resets its connections on
            # every path that frees its slot, and those alone (net.md parts B and C; M332 to M335).
            "M332", "M333", "M334", "M335",
            # WP-158 (RSK-028): a subscription is its client's, one per client and store, and
            # goes with the client; no session subscription without a token (config.md v1.5).
            "M336", "M337", "M338", "M339", "M340", "M341",
            # WP-101 (REQ-M6-004): APPS and LAUNCH are answered to the vouched session and
            # desktop alone (services.md v1.14; M342).
            "M342",
            # WP-161 (REQ-M6-004): an application runs in a job of its own with its boot channel
            # alone, under a number of its own, eight at most, refused whatever it asks, and
            # its job ends with it (services.md v1.15).
            "M346", "M347", "M348", "M349", "M350", "M354", "M357", "M358", "M360", "M361",
            # WP-162 (REQ-M6-004): an application connects to its declared services alone,
            # vouched as app:<id>#<n>, within one grant each and four for all (services.md v1.16).
            "M140", "M142", "M378", "M381", "M382", "M383", "M384",
            # WP-102 (REQ-M6-004): the session's applications run in one job, which END_SESSION
            # from the session alone ends (services.md v1.17).
            "M141", "M385", "M386", "M392", "M393", "M395",
            # WP-167 (REQ-M6-004): Sign out ends the session's job (session.md v1.8).
            "M388",
            # WP-164 (RSK-050): a job holds 32 live processes at most (syscall.md v1.15).
            "M397", "M398",
            # WP-163 (REQ-M6-004): LAUNCH is bounded in rate (services.md v1.18).
            "M401", "M405",
            # WP-169 (REQ-M6-004): LAUNCH needs an open session (services.md v1.19).
            "M406", "M407", "M408", "M409", "M411", "M413", "M414",
            # WP-172 (REQ-M6-004): the session service's exit ends its job (services.md v1.20).
            "M415",
            # WP-173 (REQ-M6-004): however the session service exits (services.md v1.20).
            "M417", "M419", "M420", "M421",
            # WP-168 (REQ-M6-004): the autostart checks each id before it asks (session.md v1.10).
            "M439",
            # WP-175 (REQ-M6-004): the autostart asks only while the desktop holds the keyboard of an
            # unlocked session, and Sign out ends it (session.md v1.11).
            "M500", "M501", "M503",
            # WP-170 (RSK-051): a job's memory is bounded (syscall.md v1.16).
            "M443", "M444", "M448", "M449", "M450", "M453", "M454",
            # WP-176 (RSK-051): what channels hold is charged, a queue grows fallibly, no cycle (syscall.md after v1.16).
            "M457", "M458", "M459", "M460", "M461", "M462", "M463", "M464", "M465", "M466", "M467", "M468",
            "M469", "M470",
            # WP-177 (RSK-051): the mapping region's places used again, its tables freed and charged.
            "M471", "M472", "M473", "M474", "M475", "M478", "M479", "M490", "M491",
            # WP-112 (REQ-M4-004): a user store is read for its owner or an administrator alone (config.md v1.6).
            "M422", "M424", "M425", "M427", "M429",
            # WP-112's review round: unusable admin, a full table told, CONFIG_WRITE, a group, SUBSCRIBE.
            "M430", "M431", "M432", "M433", "M437",
            # WP-178 (REQ-M6-004): no sign-in before the manager confirms the end of the session
            # before it (session.md v1.12).
            "M480", "M481", "M488",
            # WP-178 (REQ-M6-004): the manager's stop ends the session's job (services.md v1.21).
            "M485",
            # WP-182 (DEC-043 option A): the gate mode admits no stale verdict, the four older
            # mutation gates included (M571), and is everything --strict checks, the project-state
            # check included (M573).
            "M571", "M573",
            # and the oracle and provenance checks under --gate alone (M574, M575; red team, round 2).
            "M574", "M575",
            # WP-184 (first part): completeness of the verdicts and form of the evidence (b1, b2, i, i2, d).
            "M577", "M578", "M579", "M580", "M581",
            # WP-185 (second part): provenance and freshness of the evidence, the state file (c, e, f, i2b, j).
            "M583", "M584", "M585", "M586", "M587", "M588", "M589", "M590",
            "M591", "M592", "M593", "M594", "M595", "M596", "M597", "M598",
            "M599", "M600", "M601", "M602", "M604", "M605", "M607",
            # WP-188: the monitor allow-list (M609 prefix match, M610 phases skipped, M611 the
            # screendump argument unchecked, M612 the check never asked).
            "M609", "M610", "M611", "M612",
            # and its second round: commands as a string (M614), the boot oracle unchecked (M615),
            # key-down, mouse_move, sendkey and the screen tag widened (M616-M619).
            "M614", "M615", "M616", "M617", "M618", "M619",
            # WP-186: the CI jobs record (a condition dropped M622-M626, the path searched M627,
            # the stage caller passing the flag M628).
            "M622", "M623", "M624", "M625", "M626", "M627", "M628",
            # and its second round: the links (M631-M633), the content tightened (M634-M639), the
            # tests' and the requirements' callers (M640, M641), the resolved path (M642); M629 is not.
            "M630", "M631", "M632", "M633", "M634", "M635", "M636", "M637", "M638", "M639",
            "M640", "M641", "M642",
            # WP-189: a second copy of a registered image (M643), the record's image digest, recipe,
            # entry digest and crate false (M644-M647), the schema's required lists shortened (M648, M649).
            "M643", "M644", "M645", "M646", "M647", "M648", "M649",
            # and after the red team: the guest's refusals (M650, M651), a crate without its
            # Cargo.toml (M652), a system binary taken (M653, M654), a stale volume or record (M655,
            # M658), duplicates dropped (M656), a volume path twice (M657).
            "M650", "M651", "M652", "M653", "M654", "M655", "M656", "M657", "M658",
            # and its second round: the programs' launch paths (M659), an entry dropped (M660), a
            # crate over an override (M661), a duplicate removed (M662), the check's failure (M663).
            "M659", "M660", "M661", "M662", "M663",
            # round 4 (M665 and M676 are not: no false record passes, the volume is missing or remade).
            "M664", "M666", "M667", "M668", "M669", "M670", "M671", "M672", "M673", "M674", "M675",
            # round 5: the tree's own revision (M677, M678), plain volume paths (M679).
            "M677", "M678", "M679",
            # round 6 (M715 and M716 are not: no false record passes).
            "M698", "M699", "M700", "M701", "M702", "M703", "M704", "M705", "M706", "M707", "M708", "M709", "M710", "M711", "M712", "M713", "M714", "M717", "M718", "M719",
            # round 7 (M723-M725, M729 and M730 are not: no false record passes).
            "M720", "M721", "M722", "M726", "M727", "M728",
            # round 8 (M732 is not).
            "M731",
            # WP-194 (M743, M747 and M748 are not: still refused, or no false record).
            "M740", "M741", "M742", "M744", "M745", "M746", "M749", "M750", "M751", "M752", "M753", "M754", "M755", "M756", "M757", "M758", "M759", "M760", "M761", "M762",
            # WP-195 (M775 to M778 are not: still refused, or a build input, not a judge).
            "M770", "M771", "M772", "M773", "M774",
            # WP-195 round 2 and WP-194's T9a (M834, M835 and M842 are not).
            "M830", "M831", "M832", "M833", "M836", "M837", "M838", "M839", "M840", "M841",
            # WP-194 round 2 (M790, M791, M795, M796, M800, M812, M813 are not).
            "M792", "M793", "M794", "M797", "M798", "M799", "M801", "M802", "M803", "M804", "M806", "M807", "M808", "M809", "M810", "M811", "M814", "M815", "M816", "M817", "M818", "M819", "M820", "M821",
            # WP-194 round 3.
            "M850", "M851", "M852", "M856", "M857", "M858", "M859",
            "M860", "M861", "M862", "M863", "M864", "M865", "M866", "M867",
            # round 4 (M873 is not: no false record passes).
            "M870", "M871", "M872", "M874",
            # round 5.
            "M880", "M881", "M882", "M883", "M884", "M885", "M886", "M887", "M888", "M889",
            # WP-195, the first real run of --this-run.
            "M890",
            # WP-194 correction 6, the import's citation of the newest run.
            "M891", "M892", "M893", "M894", "M895",
            # WP-197, a passed stage's claim does not narrow.
            "M910", "M911", "M912",
            # WP-196, the gate asks of a cited run what the import asks (M902 is not: no false record passes).
            "M896", "M897", "M898", "M899", "M900", "M901",
            # WP-198, the examination of the evidence gate.
            "M733", "M734", "M735", "M736", "M737", "M739", "M875", "M876", "M877", "M878", "M879",
            "M913", "M914", "M915", "M916", "M917", "M918", "M919", "M920",
            # WP-181, the admission of a case with copies at load (M680 is not: it refuses more).
            "M681", "M682", "M683", "M687", "M688", "M689", "M690", "M691", "M692", "M693", "M694",
            "M695", "M696", "M697", "M779", "M780", "M781", "M782", "M783", "M784",
            # round 2 (M822 is not: nothing boots under it).
            "M823", "M824", "M825", "M826", "M827", "M828", "M829", "M843", "M844", "M845",
            "M926", "M927", "M928", "M929", "M930", "M931"}


def security_of(mid: str) -> bool:
    return mid in SECURITY

# Applications first (WP-17): the kernel embeds them through NAWAH_APPS_DIR (kernel/build.rs).
def target_apps():
    """Every user app the pc-qemu build steps compile, in build order, read from
    platform/pc-qemu/target.json so this list cannot drift from the real build: a hand-kept
    copy lacked exiter, sessiond and spy after WP-40, so every mutant build would have failed
    (review 2026-10-19, M8)."""
    import re
    found = []

    def walk(o):
        if isinstance(o, dict):
            for v in o.values():
                walk(v)
        elif isinstance(o, list):
            for v in o:
                walk(v)
        elif isinstance(o, str):
            m = re.fullmatch(r"user/apps/([a-z0-9_]+)/Cargo.toml", o)
            if m:
                found.append(m.group(1))

    walk(json.loads((REPO / "platform" / "pc-qemu" / "target.json").read_text(encoding="utf-8"))["build"])
    return list(dict.fromkeys(found))


APPS = target_apps()
def app_step(name):
    return (["cargo", "build", "--profile", "app", "--offline", "--manifest-path", f"user/apps/{name}/Cargo.toml",
             "--target", "x86_64-unknown-none", "--target-dir", "build/pc-qemu/cargo-user"],
            f"build/pc-qemu/cargo-user/x86_64-unknown-none/app/{name}", f"apps/{name}.elf")
KTEST_STEP = ["cargo", "build", "--profile", "ktest", "--offline", "--manifest-path", "kernel/Cargo.toml",
              "--target", "x86_64-unknown-uefi", "--target-dir", "build/pc-qemu/cargo-ktest", "--features", "ktest"]
KTEST_OUT = "build/pc-qemu/cargo-ktest/x86_64-unknown-uefi/ktest/nawah-kernel.efi"
RELEASE_STEP = ["cargo", "build", "--release", "--offline", "--manifest-path", "kernel/Cargo.toml",
                "--target", "x86_64-unknown-uefi", "--target-dir", "build/pc-qemu/cargo"]
RELEASE_OUT = "build/pc-qemu/cargo/x86_64-unknown-uefi/release/nawah-kernel.efi"
NEG_STEP = ["cargo", "build", "--release", "--offline", "--manifest-path", "kernel/Cargo.toml",
            "--target", "x86_64-unknown-uefi", "--target-dir", "build/pc-qemu/cargo-neg", "--features", "inject_ebs_fail"]
NEG_OUT = "build/pc-qemu/cargo-neg/x86_64-unknown-uefi/release/nawah-kernel.efi"


def sh(cmd, cwd, env=None, timeout=1800):
    return subprocess.run(cmd, cwd=cwd, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=timeout)


def apply(wt: Path, m) -> None:
    mid, rel, old, new, _, _ = m
    p = wt / rel
    s = p.read_text(encoding="utf-8")
    n = s.count(old)
    if n != 1:
        raise RuntimeError(f"{mid}: pattern occurs {n} times in {rel} (must be exactly once)")
    p.write_text(s.replace(old, new), encoding="utf-8")


# Every tree a mutant may touch (WP-90): the sources and the tooling that tests them. A tooling
# mutant left in place would run under every later mutant's killers. platform/ and docs/ since
# WP-194 round 3: M835 (platform/pc-qemu/target.json) and M649 (docs/schemas) stayed applied for
# the rest of their shard; ToolingMutants holds every registered mutant's file under one of these.
RESTORED = ("kernel", "user", "tools", "tests", ".github", "platform", "docs")


def reset(wt: Path) -> None:
    """Restore every tree a mutant may touch, then prove it: a tracked path left modified (or
    staged) under RESTORED fails the run rather than leak into the next mutant (WP-90)."""
    subprocess.run(["git", "checkout", "-q", "--"] + list(RESTORED), cwd=wt, check=True)
    dirty = subprocess.run(["git", "status", "--porcelain", "--untracked-files=no", "--"] + list(RESTORED),
                           cwd=wt, check=True, capture_output=True, text=True).stdout.strip()
    if dirty:
        raise RuntimeError(f"reset left tracked changes in the worktree: {dirty}")


def is_tooling(rel: str) -> bool:
    """A mutant of the lab's tooling (tools/, tests/, .github/), not of the image: its killers are
    host cases, run through the worktree's tools/project.py; no image is built and no guest case
    is swept for it (WP-90)."""
    return Path(rel).parts[0] not in ("kernel", "user")


def needs_image(target, rel, killers) -> bool:
    """Whether the mutant's image is built before its declared killers run: only for a kernel or
    user mutant with at least one guest killer. A source mutant killed by host cases alone (libui's
    unit tests, TST-M0-003's source guards) builds the image only if the fairness sweep needs it."""
    return not is_tooling(rel) and any(suite_of(target, k) is not None for k in killers)


def crate_of(rel: str):
    """The cargo package a mutated file belongs to (for `--check`): the kernel, or a user crate,
    read from the crate's own Cargo.toml (the directory user/libnawah-text holds the package
    nawah-text: M115-M121 were INVALID on 2026-10-31 while the name was guessed from the path)."""
    parts = Path(rel).parts
    if parts[0] == "kernel":
        return None
    if parts[0] != "user":
        return None
    crate_dir = REPO / parts[0] / parts[1] / parts[2] if parts[1] == "apps" else REPO / parts[0] / parts[1]
    for line in (crate_dir / "Cargo.toml").read_text(encoding="utf-8").splitlines():
        if line.startswith("name"):
            return line.split("=", 1)[1].strip().strip('"')
    return None


# The driver that judges every killer is the clean checkout's tools/project.py (WP-90): HOST_SUITES,
# host-suite-of and the PASS/FAIL decision never come from the worktree, where a tooling mutant
# could judge itself (a mutated cmd_test_host_case printing OK). Only the case's own files are
# read from the worktree, through NAWAH_ROOT.
PYPROJ = ["python3", str(REPO / "tools" / "project.py")]


def host_suite_of(wt: Path, test_id):
    """The host suite of the clean tools/project.py that holds `test_id`, or None (`wt` is kept
    for the callers; the lookup never reads the worktree)."""
    r = subprocess.run(PYPROJ + ["host-suite-of", test_id], cwd=REPO, capture_output=True, text=True,
                       env={k: v for k, v in os.environ.items() if k != "NAWAH_ROOT"})
    return r.stdout.strip() or None if r.returncode == 0 else None


# A host killer's FAIL is a kill only when the case's test runner reached a verdict and reported
# failing tests (unittest `FAILED (...)`, cargo `test result: FAILED`), and the same case passes
# on the clean tree. A case that cannot start (its file does not compile or import, a missing
# tool, a timeout) or that also fails unmutated is ERROR: a kill must be caused by the mutant.
RUNNER_FAILED = re.compile(r"^(FAILED \(|test result: FAILED)", re.M)
_CLEAN_HOST = {}


def runner_reported_failures(out: str, env) -> bool:
    m = re.search(r" run=(\S+)", out)
    scratch = env.get("NAWAH_SCRATCH_EVIDENCE")
    if not m or not scratch:
        return False
    d = Path(scratch) / m.group(1)
    text = "".join((d / f).read_text(encoding="utf-8", errors="replace") for f in ("stdout.log", "stderr.log") if (d / f).exists())
    return bool(RUNNER_FAILED.search(text))


def passes_clean(env, host_suite, test_id) -> bool:
    """The host case on the clean checkout (cached per run)."""
    if test_id not in _CLEAN_HOST:
        r = sh(PYPROJ + ["test", "--target", "host", "--suite", host_suite, "--only", test_id], REPO,
               dict(env, NAWAH_ROOT=str(REPO)))
        _CLEAN_HOST[test_id] = r.returncode == 0
    return _CLEAN_HOST[test_id]


def suite_of(target, test_id):
    t = json.loads((REPO / "platform" / target / "target.json").read_text())
    for suite, cases in t["suites"].items():
        if any(c["id"] == test_id for c in cases):
            return suite
    return None


def _write_report(rel, report):
    """Write the report as it stands, so a run killed by the gate timeout still leaves every
    mutant decided so far on disk (the M5 gate hit its 10800 s limit on 2026-10-31 and left no
    report at all)."""
    rp = REPO / rel
    rp.parent.mkdir(parents=True, exist_ok=True)
    rp.write_text(json.dumps(report, indent=1) + "\n")


def needs_release(target, killers):
    """Whether a declared killer boots the release image NAWAH.EFI (a case without its own
    artifact boots the build's, NAWAH.EFI): then the mutant's release kernel is built before
    the killers run. Keyed on TST-M1-BOOT alone, TST-M6-INTERACTIVE-BOOT found no artifact
    (SKIPPED) and, being declared, was left out of the fairness sweep too."""
    t = json.loads((REPO / "platform" / target / "target.json").read_text())
    default = t["build"]["artifact"]
    cases = {c["id"]: c for cs in t["suites"].values() for c in cs}
    return any(k in cases and cases[k].get("artifact", default) == "${OUT}/NAWAH.EFI" for k in killers)


# Kill evidence (the owner's audit of WP-138): a killer's FAIL alone does not say why it failed (a
# timeout, a setup failure and the failure of the field a mutant is about all read "killed"), and
# the scratch evidence is deleted right after each mutant. run_killers keeps, for every FAIL, the
# driver's reason, the run id and the test kernel's `|ktest|` lines of that run (the last
# KILL_LINES of each boot, each cut at KILL_LINE_CHARS) in KILLS; main() copies them into the
# mutant's report entry and prints them under its line before the scratch is emptied.
KILLS = {}
KILL_LINES = 12
KILL_LINE_CHARS = 600
KILL_REASON_CHARS = 1000

# Declared expectations: {mutant id: {declared killer: [substring, ...]}}. Every substring must
# occur in that killer's kept reason + "\n" + its kept lines, or the mutant is `expected_missed`
# and the run fails whatever the ratio: a kill that cannot be shown to be the declared one does
# not pass the gate. The strings are the lines the test kernel printed for each kill.
_NAMES = "|ktest|fail|after a create under the hook the two FAT copies do not list the same names in the directory"
_FREE = "|ktest|fail|after a create under the hook the directory's chain along the second FAT copy stands on a cluster that is free there"
_BPB = "|ktest|fat32_bpb|sector="
_JUDGED = "|ktest|fail|a boot sector was not judged as expected"
_UNREFUSED = "|ktest|fail|a write on an entry whose first cluster is no cluster of the volume was not refused before any disk write"
_LAST = "|ktest|fail|an empty write on an entry whose first cluster is the volume's last was not answered 0 with no disk write"
_PAST = "|ktest|fail|a write past the stored size on an entry whose first cluster is 1 was not answered by the corrupt-volume error with no disk write"
_K3 = "|ktest|fail|a handle without READ was not refused a mapping for writing with ERR_ACCESS"
_KEPT = "|ktest|fail|configd kept the handles its replayed requests carried"
_HELD = "|ktest|fail|the manager kept the client ends whose CONNECT replies it could not write"
_LEFT = "|ktest|fail|a refused write left a user store behind"
_TOOK = "|ktest|fail|a subscriber without a token took a user store"
_ADMIN = "|ktest|fail|an administrator was refused a user's store"
_LOADED = "|ktest|fail|a write on another user's loaded store was not refused"
_NONAME = "|ktest|fail|a name that is no user store was not answered ERR INVALID"
_FULLTAB = "|ktest|fail|a full table of user stores was not answered as the contract says"
_USED = "|ktest|fail|a later client used the socket or the connection of a client that had closed"
_IDLE = "|ktest|fail|an idle client's close left its socket behind"
_OTHER = "|ktest|fail|a client's close reset another client's connection"
_MANY = "|ktest|fail|one client held more than one subscription of a store"
_SUBSTAY = "|ktest|fail|a closed client's subscription stayed"
_ZSTAY = "|ktest|fail|the subscription of a client whose reply could not be written stayed"
_SESS = "|ktest|fail|a subscriber without a token heard a session key"
_PLAIN = "|ktest|fail|a plain service's LAUNCH or APPS was not refused ERR ACCESS by the manager"
_NOBAD = "|ktest|fail|an unknown request on a service's boot channel was not answered ERR BAD_REQUEST"
_DESK = "|ktest|fail|LAUNCH from the vouched desktop was not answered as the contract says"
_REG = "|ktest|fail|the vouched session was not given the registry of /SYSTEM/APPS"
_LAUNCH = "|ktest|fail|a LAUNCH of the vouched session was not answered as the contract states"
_REFUSED = "|ktest|fail|an application was not refused every request on its boot channel"
_MORE = "|ktest|fail|an application holds more than its boot channel"
_NOJOB = "|ktest|fail|an application is not in a job of its own under the session's job"
_SJANS = "|ktest|fail|END_SESSION or the LAUNCH after it was not answered as the contract states"
_LKALIVE = "|ktest|fail|an application of the signed-out session is still alive"
_LKSTEPS = "|ktest|fail|the sign-in, a launch or the sign-out was not as the case states"
_LKHELD = "|ktest|fail|the next sign-in went on while the end of the session before it was unconfirmed"
_MSALIVE = "|ktest|fail|an application of the session outlived the manager's stop"
_MKSTEPS = "|ktest|fail|the manager's crash was not as the case states"
_JBUNIT = "|ktest|fail|a job's count does not hold its bound"
_JBNOT = "|ktest|fail|a job's processes are not bounded"
_JMQUOTA = "|ktest|fail|a job's charge does not hold its quota"
_JMBACK = "|ktest|fail|a job's pages did not come back when its processes went"
_JMNOT = "|ktest|fail|a job's memory is not bounded"
_JMIMAGE = "|ktest|fail|an image beyond its job's quota was not refused, or one within it did not run"
_JMCHAN = "|ktest|fail|a channel or a message is not charged to its writer's job"
_JMCYCLE = "|ktest|fail|a cycle of channels was let form, or a channel's charge did not come back"
_JMLEFT = "|ktest|fail|manager or applications left something behind"
_JMIMGBUF = "|ktest|fail|an image's read buffer is not charged to its job, or a launch after its refusal failed"
_JMMAP = "|ktest|fail|a mapping's place or page tables are not given back, or its tables are not charged to its job"
_LRANS = "|ktest|fail|a LAUNCH was not answered as the rate limit states"
_SGSES = "|ktest|fail|a LAUNCH or BEGIN_SESSION of the session was not answered as the gate states"
_SGDESK = "|ktest|fail|the desktop opened the gate, or the session's exit did not close it"
_SGEXIT = "|ktest|fail|an application or a job of the session outlived the session service"
_SRKEPT = "|ktest|fail|an application of the restarted session outlived it, or the new session could not launch"
_SRCRASH = "|ktest|fail|an application of the crashed session outlived it, or the session started again could not launch"
_RLLOAD = "|ktest|fail|a user store was not loaded on a read of its owner or an administrator"
_RLAUTH = "|ktest|fail|a user store was read without its owner's or an administrator's usable token"
_RLSLOT = "|ktest|fail|a refused read or a store no volume holds took a slot of the table"
_RLFULL = "|ktest|fail|a full table stood before a policy value or a loaded store"
_ORPHAN = "|ktest|fail|an application that exited left a process of its job behind"
_JOBLEFT = "|ktest|fail|a job was left of a launch that failed or of an application that exited"
_APP_KEPT = "|ktest|fail|the manager kept a handle of a launch that failed or of an application that exited"
_NOLIST = "|ktest|fail|LIST request failed"
_CLAUNCH = "|ktest|fail|a LAUNCH of the connection case was not answered as the contract states"
_CHAND = "|ktest|fail|an application holds another number of handles than its grants give"
_CKEPT = "|ktest|fail|the manager kept a handle of a CONNECT it refused or of an application that exited"
EXPECT = {
    "M262": {"TST-M3-FAT32-FAULT-CREATE": ["exit 37", "|writes=8|", "|filled=8|", "|second_names=1|", _NAMES],
             "TST-M3-FAT32-FAULT-ONE-CREATE": ["exit 37", "|writes=8|", "|filled=8|", "|second_names=1|", _NAMES],
             "TST-M3-FAT32-FAULT-CREATE-COPIES": ["exit 37", "|calls=8|", "|second_names=1|", _NAMES]},
    "M265": {"TST-M3-FAT32-FAULT-ONE-CREATE": ["exit 37", "|writes=8|", "|filled=8|", "|second_free=1|", _FREE],
             "TST-M3-FAT32-FAULT-CREATE-COPIES": ["exit 37", "|calls=8|", "|second_free=1|", _FREE]},
    "M268": {"TST-M3-FAT32-FAULT-CREATE": ["exit 37", "|writes=8|", "|filled=8|", "|second_names=1|", "|second_longer=4|", _NAMES],
             "TST-M3-FAT32-FAULT-ONE-CREATE": ["exit 37", "|writes=8|", "|filled=8|", "|second_names=1|", "|second_longer=4|", _NAMES],
             "TST-M3-FAT32-FAULT-CREATE-COPIES": ["exit 37", "|calls=8|", "|second_names=1|", "|second_longer=4|", "|second_links=4|", _NAMES]},
    "M219": {"TST-M3-FAT32-FAULT-CREATE-COPIES": ["exit 37", "|calls=8|", "|second_shorter=2|", "|second_links=2|", _NAMES]},
    "M261": {"TST-M3-FAT32-FAULT-CREATE-COPIES": ["exit 37", "|calls=8|", "|second_names=1|", _NAMES]},
    # WP-106: the boot sectors a mutant of the mount's bounds lets through are among the last ten
    # sector lines, inside the kept window; M271's panic is shown by the line printed before it.
    "M270": {"TST-M3-FAT32-BPB": ["exit 37", "|refused=23|", "|accepted=10|", "|wrong=3|",
                                  _BPB + "mul_wrap|clusters=131008|data_start=64|mount=1",
                                  _BPB + "add_wrap|clusters=131056|data_start=16|mount=1",
                                  _BPB + "zero_start|clusters=131072|data_start=0|mount=1", _JUDGED]},
    "M271": {"TST-M3-FAT32-BPB": ["exit 35", _BPB + "fatsz16|refused=K_E_FS_BAD_BPB|mount=1"]},
    "M272": {"TST-M3-FAT32-BPB": ["exit 37", "|refused=24|", "|accepted=9|", "|wrong=2|",
                                  _BPB + "over_max|clusters=268435446|data_start=2097184|mount=1",
                                  _BPB + "too_many|clusters=2147483615|data_start=2147483680|mount=1", _JUDGED]},
    "M273": {"TST-M3-FAT32-BPB": ["exit 37", "|refused=25|", "|accepted=8|", "|wrong=1|",
                                  _BPB + "fat_small|clusters=129023|data_start=2048|mount=1", _JUDGED]},
    "M274": {"TST-M3-FAT32-BPB": ["exit 37", "|mount_same=30",
                                  _BPB + "spc8|clusters=65525|data_start=2080|mount=0",
                                  _BPB + "big_fat|clusters=65525|data_start=16777248|mount=0",
                                  _BPB + "max_ok|clusters=268435445|data_start=2097184|mount=0",
                                  "|ktest|fail|the mount did not answer a boot sector as its validation does"]},
    "M275": {"TST-M3-FAT32-BPB": ["exit 37", "|refused=27|", "|accepted=6|", "|wrong=1|",
                                  _BPB + "big_fat|refused=K_E_FS_BAD_BPB|mount=1", _JUDGED]},
    # WP-147: the made-up entry's one line; the failure is the kernel's own.
    "M276": {"TST-M3-FAT32-BAD-FIRST": ["exit 37", "|one_writes=5|", "|one_empty=0|", "|one_link=512|",
                                        "|one_link_writes=2|", "|hello_ok=0|", "|one_full=K_E_FS_DISK_FULL|", _UNREFUSED]},
    "M277": {"TST-M3-FAT32-BAD-FIRST": ["exit 37", "|past_end_empty=0|", "|far_empty=0|", _UNREFUSED]},
    "M278": {"TST-M3-FAT32-BAD-FIRST": ["exit 37", "|past_end_empty=0|", _UNREFUSED]},
    "M279": {"TST-M3-FAT32-BAD-FIRST": ["exit 37", "|last_empty=K_E_FS_CORRUPT|", _LAST]},
    "M280": {"TST-M3-FAT32-BAD-FIRST": ["exit 37", "|one_past=K_E_FS_RANGE|", _PAST]},
    # WP-149: the case's one line; the failure is the kernel's own.
    "M281": {"TST-M3-VMO-MAP-RIGHTS": ["exit 37", "|write_noread=mapped|", "|leak=1|", _K3]},
    # WP-107: the live balance's one line; every token stays: the body's six, the 20 replays' and
    # the second client's two (its request's and that of the replay whose reply cannot be written).
    "M323": {"TST-M4-CONFIG-RETRY": ["exit 37", "|body_grew=6|", "|replays_grew=20|", "|unwritable_grew=2|", _KEPT]},
    # WP-156: the case's one line: the three client ends stay with the manager and config keeps
    # their three slots.
    "M324": {"TST-M4-SVC-CONNECT-NOREAD": ["exit 37", "|mgr_grew=3|", "|cfg_grew=3|", _HELD]},
    # WP-157: the case's one line. M325: the two refused writes leave their stores (EXPORT finds
    # both). M326: the eight subscribers take the eight slots, so the user's own SET is refused.
    # M327: the administrator's SET on the store the user was refused is refused too.
    "M325": {"TST-M4-CONFIG-STORE-AUTHZ": ["exit 37", "|other_export=OK|", "|import_export=OK|", _LEFT]},
    "M327": {"TST-M4-CONFIG-STORE-AUTHZ": ["exit 37", "|admin_set=ERR ACCESS|", _ADMIN]},
    # The review round, the case's second line. M328: the user's SET on the loaded store is
    # applied (version 2) and EXPORT no longer lists the administrator's value. M329: the
    # subscriber to user/0 is accepted. M330: user/10000 is a store that is not loaded. M331: the
    # ninth store is refused as if the administrator had no right.
    "M328": {"TST-M4-CONFIG-STORE-AUTHZ": ["exit 37", "|loaded_other=OK 2|", "|loaded_kept=0|", _LOADED]},
    "M329": {"TST-M4-CONFIG-STORE-AUTHZ": ["exit 37", "|sub_zero=ERR ACCESS|", _NONAME]},
    "M330": {"TST-M4-CONFIG-STORE-AUTHZ": ["exit 37", "|sub_big=ERR ACCESS|", _NONAME]},
    "M331": {"TST-M4-CONFIG-STORE-AUTHZ": ["exit 37", "|full_set=ERR ACCESS|", _FULLTAB]},
    # WP-108: the case's one line. M332: client B, in A's slot, sees A's connection as its own
    # and finds A's port taken (it reads A's datagram too, when the echo has come: in the line,
    # not declared, as no expectation rests on an echo). M333: the port of the client that
    # closed while idle stays taken. M334: A's socket is gone but its connection is B's. M335:
    # C's close resets the connection B opened.
    "M332": {"TST-M4-NET-CLIENT-DROP": ["exit 37", "|tcp_a=OK state=ESTABLISHED|", "|reopen=ERR EXISTS|", _USED]},
    "M333": {"TST-M4-NET-CLIENT-DROP": ["exit 37", "|idle_reopen=ERR EXISTS|", _IDLE]},
    "M334": {"TST-M4-NET-CLIENT-DROP": ["exit 37", "|tcp_a=OK state=ESTABLISHED|", _USED]},
    "M335": {"TST-M4-NET-CLIENT-DROP": ["exit 37", "|tcp_b=ERR CLOSED|", _OTHER]},
    # WP-158: the case's two lines. M336: X's eight subscriptions of device all stand, with its
    # one of policy, and Y is refused. M337: neither X's nor Z's subscriptions go with their
    # client. M338: the session subscriber is accepted and hears the key. M339: Z's subscription
    # stays (the reply-failure path) while X's went. M340: X's subscriptions stay (the idle
    # path) while Z's end, on the other path, is closed. M341: X's subscription of the first
    # store goes and that of policy stays. Where two would share their changed fields, each
    # names one that holds, with its pinned value.
    "M336": {"TST-M4-CONFIG-SUBS": ["exit 37", "|x_grew=9|", "|y_sub=ERR FULL|", _MANY]},
    "M337": {"TST-M4-CONFIG-SUBS": ["exit 37", "|x_gone=0|", "|z_gone=0|", "|z_end_closed=0|", _SUBSTAY]},
    "M338": {"TST-M4-CONFIG-SUBS": ["exit 37", "|sess_sub=OK|", "|sess_heard=CHANGED session subs.s 1|", _SESS]},
    "M339": {"TST-M4-CONFIG-SUBS": ["exit 37", "|x_gone=1|", "|z_gone=0|", "|z_end_closed=0|", _ZSTAY]},
    "M340": {"TST-M4-CONFIG-SUBS": ["exit 37", "|x_gone=0|", "|x_end_closed=0|", "|z_end_closed=1|", _SUBSTAY]},
    "M341": {"TST-M4-CONFIG-SUBS": ["exit 37", "|x_gone=0|", "|x_pol_closed=0|", "|x_end_closed=1|", _SUBSTAY]},
    # WP-101: the case's one line; each lab service's exit code is what came back (0x51: the
    # first reply was another than the expected one; 0x61: no reply to the first request).
    # M342: the two plain services are answered as the vouched are. M343: the unknown request
    # gets no reply. M344: the desktop's LAUNCH is refused.
    "M342": {"TST-M6-LAUNCH-DENIED": ["exit 37", "|plain_launch=0x51|", "|plain_apps=0x51|", _PLAIN]},
    "M343": {"TST-M6-LAUNCH-DENIED": ["exit 37", "|unknown=0x61|", _NOBAD]},
    "M344": {"TST-M6-LAUNCH-DENIED": ["exit 37", "|desktop_launch=0x51|", _DESK]},
    # M345: the session is answered `OK clock notes other`, another reply than the expected one.
    "M345": {"TST-M6-LAUNCH-DENIED": ["exit 37", "|session_apps=0x51|", _REG]},
    # WP-161: the case's one line (kept as the local run of 2026-11-19 printed it). M346: the
    # eight share the manager's own job and the orphan's child lives. M347: two handles each. M348: the child lives, in a ninth job. M349: the ninth is
    # started as #12 (0x0c). M350: step 3 is answered #1 while clock#1 runs. M351: it is answered
    # #100 (0x64). M352, M354: the manager's count above 25 (v1.17: the session's job). M353, M356: jobs left. M355: the
    # request with two handles closes each channel, so four requests of each are not refused
    # (four handles more each). M357: none of the six is.
    "M346": {"TST-M6-APP-SPAWN": ["exit 37", "|session=0x40|", "|in_session=0|parents=1|jobs=1|live_jobs=9|orphans=1|", _NOJOB]},
    "M347": {"TST-M6-APP-SPAWN": ["exit 37", "|apps=8|waiting=8|handles=16|under_root=0|", _MORE]},
    "M348": {"TST-M6-APP-SPAWN": ["exit 37", "|in_session=8|parents=1|jobs=8|live_jobs=10|orphans=1|", _ORPHAN]},
    "M349": {"TST-M6-APP-SPAWN": ["exit 37", "|session=0x590c|apps=0|", _LAUNCH]},
    "M350": {"TST-M6-APP-SPAWN": ["exit 37", "|session=0x5301|apps=0|", _LAUNCH]},
    "M351": {"TST-M6-APP-SPAWN": ["exit 37", "|session=0x5364|apps=0|", _LAUNCH]},
    "M352": {"TST-M6-APP-SPAWN": ["exit 37", "|live_jobs=9|orphans=0|mgr_handles=27|", _APP_KEPT]},
    "M353": {"TST-M6-APP-SPAWN": ["exit 37", "|live_jobs=11|orphans=0|mgr_handles=27|", _JOBLEFT]},
    "M354": {"TST-M6-APP-SPAWN": ["exit 37", "|live_jobs=9|orphans=0|mgr_handles=33|", _APP_KEPT]},
    "M355": {"TST-M6-APP-SPAWN": ["exit 37", "|session=0x40|apps=8|waiting=0|handles=40|", _REFUSED]},
    "M356": {"TST-M6-APP-SPAWN": ["exit 37", "|live_jobs=110|orphans=0|mgr_handles=126|", _JOBLEFT]},
    "M357": {"TST-M6-APP-SPAWN": ["exit 37", "|session=0x40|apps=8|waiting=0|handles=56|", _REFUSED]},
    # The review round's four. M358: the manager is gone after the closer's close, so the test
    # kernel's LIST has no answer. M359: its end of that channel stays. M360: the closer's place
    # went to a clock, so its process and its job stay. M361: sixteen handles stay.
    "M358": {"TST-M6-APP-SPAWN": ["exit 37", "|ktest|app_spawn|list_error=", _NOLIST]},
    "M359": {"TST-M6-APP-SPAWN": ["exit 37", "|live_jobs=9|orphans=0|mgr_handles=26|", _APP_KEPT]},
    "M360": {"TST-M6-APP-SPAWN": ["exit 37", "|live_jobs=10|orphans=0|mgr_handles=27|", _JOBLEFT]},
    "M361": {"TST-M6-APP-SPAWN": ["exit 37", "|live_jobs=9|orphans=0|mgr_handles=41|", _APP_KEPT]},
    # WP-162: TST-M6-APP-CONNECT-DENIED (kept as the local run of 2026-11-20 printed it, after
    # the review round). M140, M378, M382 and M383 leave the test kernel's line as it is: the
    # case fails on its markers, the names the services hear (M140), the applications' traces
    # (M378: `net` answered ERR UNKNOWN and netonly granted config; M382: both granted config
    # again; M383: both refused display, netonly granted config). M142: connx's CONNECT session
    # reaches the launcher, which reads it as the reply to its next LAUNCH. M379, M380, M381:
    # more connections than the grants give (one more each, one more in all, every one). M384:
    # the client end `stuck` could not take stays in the manager.
    "M140": {"TST-M6-APP-CONNECT-DENIED": ["missing markers ['|text=svc|connect|app:connx#1', '|text=svc|connect|app:both#2', '|text=svc|connect|app:stuck#4', '|text=svc|connect|app:conn#8']"]},
    "M142": {"TST-M6-APP-CONNECT-DENIED": ["exit 37", "|session=0x5300|apps=0|", _CLAUNCH]},
    "M378": {"TST-M6-APP-CONNECT-DENIED": ["missing markers ['|text=app:connx#1|net=ERR ACCESS|session=ERR ACCESS|config=OK|ping=OK served|again=ERR LIMIT', '|text=app:netonly#3|config=ERR ACCESS'"]},
    "M379": {"TST-M6-APP-CONNECT-DENIED": ["exit 37", "|waiting=5|handles=12|mgr_handles=20|", _CHAND]},
    "M380": {"TST-M6-APP-CONNECT-DENIED": ["exit 37", "|waiting=5|handles=10|mgr_handles=20|", _CHAND]},
    "M381": {"TST-M6-APP-CONNECT-DENIED": ["exit 37", "|waiting=5|handles=15|mgr_handles=20|", _CHAND]},
    "M382": {"TST-M6-APP-CONNECT-DENIED": ["missing markers ['|text=app:both#2|config=OK|display=OK|again=ERR LIMIT']"]},
    "M383": {"TST-M6-APP-CONNECT-DENIED": ["missing markers ['|text=app:both#2|config=OK|display=OK|again=ERR LIMIT', '|text=app:netonly#3|config=ERR ACCESS'"]},
    "M384": {"TST-M6-APP-CONNECT-DENIED": ["exit 37", "|handles=9|mgr_handles=21|", _CKEPT]},
    # WP-102: TST-M6-SESSION-JOB (kept as the local run of 2026-11-20 printed it, after the
    # review round). The session's step k that saw another reply is 0x5k00. M141: the ended
    # session's applications run on, so END_SESSION again is not ENDED 0. M385: the same, the
    # applications' jobs under the root job (and in TST-M6-APP-SPAWN the eight there). M386:
    # the desktop and `sessions` end the session (0x51 each) before the session does. M387: the
    # LAUNCH after END_SESSION fails. M392: `sessions` ends it. M393: each is refused and ends it
    # all the same. M394: ENDED 2 where none is left. M395: a session job per LAUNCH (and in
    # TST-M6-APP-SPAWN eight parents).
    "M141": {"TST-M6-SESSION-JOB": ["exit 37", "|session=0x5400|", "|nest=1|idle=1|under_root=0|in_session=1|live_jobs=3|", _SJANS]},
    "M385": {"TST-M6-SESSION-JOB": ["exit 37", "|session=0x5400|", "|nest=1|idle=1|under_root=1|in_session=0|", _SJANS],
             "TST-M6-APP-SPAWN": ["exit 37", "|under_root=8|in_session=0|parents=1|", _NOJOB]},
    "M386": {"TST-M6-SESSION-JOB": ["exit 37", "|session=0x5300|desktop=0x51|sessions=0x51|", _SJANS]},
    "M387": {"TST-M6-SESSION-JOB": ["exit 37", "|session=0x5500|desktop=0x40|sessions=0x40|", _SJANS]},
    "M392": {"TST-M6-SESSION-JOB": ["exit 37", "|session=0x5300|desktop=0x40|sessions=0x51|", _SJANS]},
    "M393": {"TST-M6-SESSION-JOB": ["exit 37", "|session=0x5300|desktop=0x40|sessions=0x40|", _SJANS]},
    "M394": {"TST-M6-SESSION-JOB": ["exit 37", "|session=0x5400|desktop=0x40|sessions=0x40|stay=0|", _SJANS]},
    "M395": {"TST-M6-SESSION-JOB": ["exit 37", "|session=0x5400|", "|nest=1|idle=1|under_root=0|in_session=1|live_jobs=4|", _SJANS],
             "TST-M6-APP-SPAWN": ["exit 37", "|in_session=8|parents=8|", _NOJOB]},
    # WP-167: TST-M6-LOGOUT-KILLS (kept as the local run of 2026-11-20 printed it). M388: the
    # signed-out session's three processes, its three jobs and the manager's seven handles stay.
    # M389: the session traces apps=0. M396: the answer is taken for a CONNECT's and nothing is
    # traced.
    # Since WP-178 a sign-in held after M388's silent Sign out asks END_SESSION itself, so the job ends before the
    # case's back= line; M388 is known by phase 4's sign-in held and never typed again (the pending line reads the
    # session still signed out), whether the case then ends by the mutants' 300 s cap or by exit 37 (both kept).
    "M388": {"TST-M6-LOGOUT-KILLS": ["|pending|n=1|signed=OK no_session user=- changes=6 display=1 input=1 focus=session|launch=ERR NO_SESSION|"]},
    "M389": {"TST-M6-LOGOUT-KILLS": ["forbidden present ['|text=session|jobs=ended|apps=0']"]},
    # Since WP-178 the misqueued answer leaves END_SESSION unconfirmed: after the thaw ENDING still reads it sent.
    "M396": {"TST-M6-LOGOUT-KILLS": ["exit 37", "|deaf=0|nest=0|idle=0|phase=1", "|thawed=1|ending=OK end=sent held=1|", _LKSTEPS]},
    # WP-164: TST-M6-JOB-BOUND (kept as the local run of 2026-11-21 printed it). M397: the count's
    # own check gives 40 places of 40. M398: every process counted in the root, hog's job counts
    # none while 65 live. M399: a place given back stays taken. M400: 33 places.
    "M397": {"TST-M6-JOB-BOUND": ["exit 37", "|unit|taken=40|refused=0|", _JBUNIT]},
    "M398": {"TST-M6-JOB-BOUND": ["exit 37", "|hog_live=65|hog_count=0|", _JBNOT]},
    "M399": {"TST-M6-JOB-BOUND": ["exit 37", "|again=0|counted=32|back=32|", _JBUNIT]},
    "M400": {"TST-M6-JOB-BOUND": ["exit 37", "|unit|taken=33|", _JBUNIT]},
    "M401": {"TST-M6-LAUNCH-RATE": ["exit 37", "|session=0x5711|", _LRANS]},
    "M402": {"TST-M6-LAUNCH-RATE": ["exit 37", "|session=0x5400|", _LRANS]},
    "M403": {"TST-M6-LAUNCH-RATE": ["exit 37", "|session=0x5a00|", _LRANS]},
    "M404": {"TST-M6-LAUNCH-RATE": ["exit 37", "|session=0x5900|", _LRANS]},
    "M405": {"TST-M6-LAUNCH-RATE": ["exit 37", "|session=0x5710|", _LRANS]},
    "M406": {"TST-M6-SESSION-GATE": ["exit 37", "|session=0x5100|desktop=0x5200|", _SGSES]},
    "M407": {"TST-M6-SESSION-GATE": ["exit 37", "|session=0x0|desktop=0x5100|", _SGDESK]},
    "M408": {"TST-M6-SESSION-GATE": ["exit 37", "|session=0x5600|", _SGSES]},
    "M409": {"TST-M6-SESSION-GATE": ["exit 37", "|session=0x0|desktop=0x5200|", _SGDESK]},
    "M411": {"TST-M6-SESSION-GATE": ["exit 37", "|session=0x5900|", _SGSES]},
    "M412": {"TST-M6-SESSION-GATE": ["exit 37", "|session=0x5300|", _SGSES]},
    "M415": {"TST-M6-SESSION-GATE": ["exit 37", "|stays=1|waiting=1|live_jobs=2|mgr_handles=4|", _SGEXIT]},
    "M416": {"TST-M6-SESSION-GATE": ["exit 37", "|stays=0|waiting=0|live_jobs=1|mgr_handles=1|", _SGEXIT]},
    # WP-173 (services.md v1.20): a RESTART's exit (0x40, the manager stopping), a crash (killed while
    # ready, started again on failure) and a STOP end the job too, and close the gate.
    "M417": {"TST-M6-SESSION-RESTART": ["exit 37", "|exit=0x40|restarts=1|held=1|stays=2|new_job=0|live_jobs=3|mgr_handles=7|", _SRKEPT]},
    "M418": {"TST-M6-SESSION-RESTART": ["exit 37", "|exit=0x5100|restarts=3|held=0|stays=0|new_job=0|live_jobs=0|mgr_handles=0|", _SRKEPT]},
    "M419": {"TST-M6-SESSION-RESTART": ["exit 37", "|exit=0x20000|restarts=2|held=1|stays=2|new_job=0|live_jobs=3|mgr_handles=7|", _SRCRASH]},
    "M420": {"TST-M6-SESSION-RESTART": ["exit 37", "|exit=0xe4|restarts=3|held=0|stays=0|new_job=0|live_jobs=0|mgr_handles=0|", _SRKEPT]},
    "M421": {"TST-M6-SESSION-RESTART": ["exit 37", "|exit=0xe4|restarts=3|held=0|stays=4|new_job=0|live_jobs=5|mgr_handles=13|", _SRKEPT]},
    # WP-112 (config.md v1.6): a user store is read for its owner's or an administrator's usable token
    # alone, loaded on that read; a refused read and a store no volume holds take no slot.
    "M422": {"TST-M4-CONFIG-READ-LOAD": ["exit 37", "|ktest|config_read_load|bare=OK 1 mine|",
                      "|other=OK 1 hidden|other_export=OK;lab.read 1 hidden|absent=6|filled=5|", _RLAUTH]},
    "M423": {"TST-M4-CONFIG-READ-LOAD": ["exit 37", "|admin=ERR NOT_FOUND|", "|full_set=OK 1|full_read=ERR NOT_FOUND|", _RLLOAD]},
    "M424": {"TST-M4-CONFIG-READ-LOAD": ["exit 37", "|revoked=OK 2 new|revoked_export=OK;lab.read 2 new|",
                                         "|admin_expired=OK 1 theirs|", "|admin_revoked=OK 1 theirs|", _RLAUTH]},
    "M425": {"TST-M4-CONFIG-READ-LOAD": ["exit 37", "|absent=6|filled=0|", _RLSLOT]},
    "M426": {"TST-M4-CONFIG-READ-LOAD": ["exit 37", "|resolve=ERR NOT_FOUND|", _RLLOAD]},
    "M427": {"TST-M4-CONFIG-READ-LOAD": ["exit 37", "|bare=ERR NOT_FOUND|resolve=OK user 1 mine|bare_loaded=OK 1 mine|",
                      "|other_loaded=OK 1 theirs|other_loaded_export=OK;lab.read 1 theirs|other=ERR NOT_FOUND|", _RLAUTH]},
    "M428": {"TST-M4-CONFIG-READ-LOAD": ["exit 37", "|absent=6|filled=6|full_set=ERR INVALID|full_read=ERR NOT_FOUND|", _RLSLOT]},
    "M429": {"TST-M4-CONFIG-READ-LOAD": ["exit 37", "|other_loaded=ERR NOT_FOUND|other_loaded_export=OK;lab.read 1 theirs|", _RLAUTH]},
    # WP-112's review round: with the table full, minted tokens, a write after a read-load, SUBSCRIBE.
    "M430": {"TST-M4-CONFIG-READ-LOAD": ["exit 37", "|admin_expired=OK 1 theirs|", "|admin_revoked=OK 1 theirs|", _RLAUTH]},
    "M431": {"TST-M4-CONFIG-READ-LOAD": ["exit 37", "|refused_full=ERR INVALID|bare_full=ERR INVALID|", _RLAUTH]},
    "M432": {"TST-M4-CONFIG-READ-LOAD": ["exit 37", "|cw=OK 1 theirs|", _RLAUTH]},
    "M433": {"TST-M4-CONFIG-READ-LOAD": ["exit 37", "|grp=OK 1 theirs|", _RLAUTH]},
    "M434": {"TST-M4-CONFIG-READ-LOAD": ["exit 37", "|loaded_full=ERR INVALID|resolve_full=ERR INVALID|", _RLFULL]},
    "M435": {"TST-M4-CONFIG-READ-LOAD": ["exit 37", "|policy_full=ERR INVALID|", _RLFULL]},
    # the guest passes: the host check finds the write in slot A, generation 1, and no slot B
    "M436": {"TST-M4-CONFIG-READ-LOAD": ["host checks", "/SYSTEM/CFGU1001.B NAWAH-CFG 1 2  -> 2",
                      "/SYSTEM/CFGU1001.A lab.read 1 mine\\n -> 1"]},
    "M437": {"TST-M4-CONFIG-READ-LOAD": ["exit 37", "|sub_loaded=OK|", _RLAUTH]},
    # Signed in (focus=display) and still refused: since WP-178 M391's, M396's and M482's kills refuse the launch too,
    # but with the second sign-in held (focus=session).
    "M410": {"TST-M6-LOGOUT-KILLS": ["exit 37", " focus=display|launch=ERR NO_SESSION|deaf=0|in_session=0|phase=3", _LKSTEPS]},
    "M413": {"TST-M6-LOGOUT-KILLS": ["exit 37", "|gate|before=OK app:deaf#1|", _LKALIVE]},
    "M414": {"TST-M6-LOGOUT-KILLS": ["exit 37", "|gate|before=ERR NO_SESSION|after=OK app:deaf#3|", _LKSTEPS]},
    # WP-168 (session.md v1.10): the autostart from the administrator's store CFGU1000.A.
    "M391": {"TST-M6-LOGOUT-KILLS": ["exit 37", "|deaf=1|nest=0|idle=0|phase=1", "|thawed=1|ending=OK end=sent held=1|", _LKSTEPS]},
    # Since WP-175 app:deaf#4 alone is phase 4's pinned launch: M438 is known by the launch after the second sign-in
    # numbered 4, not 3 (the ninth id took #3). Phase 1's count of deaf is not pinned: it is read before or after the
    # ninth launch (deaf=2 on a scratch run, deaf=1 on CI run 44949893901).
    "M438": {"TST-M6-LOGOUT-KILLS": ["exit 37", "|launch=OK app:deaf#4|deaf=1|in_session=1|phase=3", _LKSTEPS]},
    "M439": {"TST-M6-LOGOUT-KILLS": ["missing markers ['|text=session|autostart|invalid=4']; forbidden present []"]},
    "M441": {"TST-M6-LOGOUT-KILLS": ["missing markers ['|text=session|autostart=none']; forbidden present ['|text=session|autostart=unavailable']"]},
    "M442": {"TST-M6-LOGOUT-KILLS": ["missing markers ['|text=session|autostart=done|launched=2|passed=6|over=1']; forbidden present []"]},
    # WP-178 (session.md v1.12, services.md v1.21): the held sign-in, ENDED, the manager's stop and crash.
    "M480": {"TST-M6-LOGOUT-KILLS": ["exit 37", "|ending=OK end=sent held=0|auth=OK waiting=1 lock_unsent=0|", _LKHELD]},
    "M481": {"TST-M6-LOGOUT-KILLS": ["exit 37", "|ending=OK end=none held=0|auth=OK waiting=1 lock_unsent=0|", _LKHELD]},
    "M482": {"TST-M6-LOGOUT-KILLS": ["exit 37", "|thawed=1|ending=OK end=refused held=1|", _LKSTEPS]},
    "M483": {"TST-M6-LOGOUT-KILLS": ["host checks ['host_check failed: python3 -I tools/transcript.py streams ",
                                     "platform/pc-qemu/expect/logout-kills.txt -> 1']"]},
    "M484": {"TST-M6-LOGOUT-KILLS": ["exit 37", "|ending=OK end=sent held=0|auth=OK waiting=0 lock_unsent=0|", _LKHELD]},
    "M488": {"TST-M6-LOGOUT-KILLS": ["exit 37", "|ending=OK end=sent held=1|auth=OK waiting=1 lock_unsent=0|", _LKHELD]},
    "M485": {"TST-M6-MANAGER-STOP": ["exit 37", "|stopped|deaf=0|nest=0|idle=1|", "|processes_after=1|clean=0", _MSALIVE]},
    "M487": {"TST-M6-MANAGER-KILLED": ["missing markers ['|text=session|manager=gone|end=sent'"]},
    # M489: the session stays after its manager's loss (the trace kept): the out line and the attempt read it alive.
    "M489": {"TST-M6-MANAGER-KILLED": ["exit 37", "|killed=1|session=1|deaf=0|nest=0|idle=1|",
                                       "|attempt|session=1|auth=0|input=0|tokens_new=0|", _MKSTEPS]},
    # WP-175 (session.md v1.11): the autostart's pauses, its stale answer and its channel to config. M502 applies
    # config's answer after the lock, which phase 5's counts of the traces show (stale=0|none=1). M500 is known by the
    # resumed line (nothing started at the unlock), which M502's kill prints too: M502 is told from M500 by the
    # counts, not the reverse; what M500 does while locked is not in the kept lines (the session's traces are not kept).
    "M500": {"TST-M6-LOGOUT-KILLS": ["exit 37", "|resumed|elevate=ERR CANCELLED|deaf=0|nest=0|idle=0|config_handles=0|phase=5", "|failed=resume,", _LKSTEPS]},
    "M501": {"TST-M6-LOGOUT-KILLS": ["exit 37", "|elevation=OK prompt done=0|thawed=1|deaf=1|", "|failed=resume,", _LKSTEPS]},
    "M502": {"TST-M6-LOGOUT-KILLS": ["exit 37", "|held=1|stale=0|none=1|", "|failed=resume,", _LKSTEPS]},
    "M503": {"TST-M6-LOGOUT-KILLS": ["exit 37", "|config_handles=1|deaf=0|phase=4", "|failed=cancel,resume,", _LKSTEPS]},
    "M504": {"TST-M6-LOGOUT-KILLS": ["exit 37", "|config_handles=1|held=1|", "|config_handles=2|deaf=0|phase=4", "|failed=cancel,resume,", _LKSTEPS]},
    # WP-170 (syscall.md v1.16): a job's memory is bounded; each by exit 37, fields of one of the case's lines with
    # other values than the pinned ones, and the failure message of the check it breaks.
    "M443": {"TST-M6-JOB-MEMORY": ["exit 37", "|quota=8192|taken=1|refused=0|again=1|", _JMQUOTA]},
    "M444": {"TST-M6-JOB-MEMORY": ["exit 37", "|reserve=16384|over=0|within=1|", _JMQUOTA]},
    "M445": {"TST-M6-JOB-MEMORY": ["exit 37", "|refused=1|again=1|back=0|root=1|reserve=16384|over=1|within=1|root_over=1|vmo_refused=0|", _JMQUOTA]},
    "M446": {"TST-M6-JOB-MEMORY": ["exit 37", "|again=0|back=8192|", "|exact_back=8192|", _JMQUOTA]},
    "M447": {"TST-M6-JOB-MEMORY": ["exit 37", "|children=2|clocks=1|freed=0|", _JMBACK]},
    "M448": {"TST-M6-JOB-MEMORY": ["exit 37", "|children=4|clocks=1|", _JMNOT]},
    "M449": {"TST-M6-JOB-MEMORY": ["exit 37", "|over=LOADED|over_held=0|", "|exact_held=0|", _JMIMAGE]},
    "M450": {"TST-M6-JOB-MEMORY": ["exit 37", "|over=K_E_AS_QUOTA|over_held=0|exact_pages=8192|exact_held=0|exact_exit=0x20000|", _JMIMAGE]},
    "M451": {"TST-M6-JOB-MEMORY": ["exit 37", "|exact_back=8192|", "|clean=0|charged_delta=", _JMIMAGE]},
    "M452": {"TST-M6-JOB-MEMORY": ["exit 37", "|vmo_pages=32|vmo_back=32|", "|clean=0|charged_delta=", _JMQUOTA]},
    "M453": {"TST-M6-JOB-MEMORY": ["exit 37", "|reserve=unset|", _JMQUOTA]},
    "M454": {"TST-M6-JOB-MEMORY": ["exit 37", "|root=1|reserve=0|", _JMQUOTA]},
    "M455": {"TST-M6-JOB-MEMORY": ["exit 37", "|image|counted=0|", _JMIMAGE]},
    "M456": {"TST-M6-JOB-MEMORY": ["exit 37", "|quota=8192|taken=0|refused=0|", _JMQUOTA]},
    # WP-176 (syscall.md v1.17): channels, messages and the image's read buffer charged; a panic kill (exit 35) is
    # known by the last line it reached (the harness keeps |ktest| lines only).
    "M457": {"TST-M6-JOB-MEMORY": ["exit 35", "|both=2|empty=0|travel_clean=1|held=8|", "|heap|filled=1|"]},
    "M458": {"TST-M6-JOB-MEMORY": ["missing markers ['|text=app:chan#1|err=10|top_err=10|handle_err=10|kept=1|create_err=10|empty=0', "]},
    "M459": {"TST-M6-JOB-MEMORY": ["exit 37", "|chan|channel=2|", _JMCHAN]},
    "M460": {"TST-M6-JOB-MEMORY": ["exit 37", "|handles=0|both=1|", _JMCHAN]},
    "M461": {"TST-M6-JOB-MEMORY": ["exit 35", "|both=2|empty=0|travel_clean=1|held=5|"]},
    "M462": {"TST-M6-JOB-MEMORY": ["exit 35", "|image_buf|as_size=1|buffer_back=0|"]},
    "M463": {"TST-M6-JOB-MEMORY": ["exit 37", "|pages=8192|back=12|", "|clean=0|charged_delta=12|", _JMCYCLE]},
    "M464": {"TST-M6-JOB-MEMORY": ["exit 37", "|travel_loaded=1|", _JMCHAN]},
    "M465": {"TST-M6-JOB-MEMORY": ["exit 37", "|freed=8182|first_back=10|", _JMBACK]},
    "M466": {"TST-M6-JOB-MEMORY": ["exit 37", "|closed_back=3|create_refused=1|write_refused=0|", _JMCHAN]},
    "M467": {"TST-M6-JOB-MEMORY": ["exit 37", "|clean=0|charged_delta=", _JMLEFT]},
    "M468": {"TST-M6-JOB-MEMORY": ["exit 35", "|heap_step|grow=NoMemory|"]},
    "M469": {"TST-M6-JOB-MEMORY": ["exit 37", "|image_buf|as_size=0|buffer_back=0|near=Ok|", _JMIMGBUF]},
    "M470": {"TST-M6-JOB-MEMORY": ["exit 35", "|heap_step|buffers=NoMemory|"]},
    # WP-177 (syscall.md v1.18): the mapping region's slots and tables; each by fields of the map| line.
    "M471": {"TST-M6-JOB-MEMORY": ["exit 37", "|map|maps=512|same=0|", _JMMAP]},
    "M472": {"TST-M6-JOB-MEMORY": ["exit 37", "|tables=2|charged=1|", "|quota_tables=6|", _JMMAP]},
    "M473": {"TST-M6-JOB-MEMORY": ["exit 37", "|held=1|peak=2|tables=1|charged=1|more=1|two=1|two_held=1|", "|quota=OK|", _JMMAP]},
    "M474": {"TST-M6-JOB-MEMORY": ["exit 37", "|held=0|peak=2|tables=1|charged=0|", "|quota=OK|", _JMMAP]},
    "M475": {"TST-M6-JOB-MEMORY": ["exit 37", "|two=0|two_held=3|", "|rewide=0|", _JMMAP]},
    "M476": {"TST-M6-JOB-MEMORY": ["exit 37", "|held=1|peak=2|tables=1|charged=0|", "|two_held=2|", _JMMAP]},
    "M477": {"TST-M6-JOB-MEMORY": ["exit 37", "|quota_tables=1|back=1|frames_delta=0|", _JMMAP]},
    "M478": {"TST-M6-JOB-MEMORY": ["exit 37", "|wide_held=3|wide_gone_tables=2|", _JMMAP]},
    "M479": {"TST-M6-JOB-MEMORY": ["exit 37", "|wide_gone_tables=3|", "|quota_tables=3|", _JMMAP]},
    "M490": {"TST-M6-JOB-MEMORY": ["exit 37", "|beside=1|wide_tables=3|", "|rewide=2|", _JMMAP]},
    "M491": {"TST-M6-JOB-MEMORY": ["exit 37", "|rewide=1|", _JMMAP]},
}


def expect_errors():
    """EXPECT checked statically: every mutant registered, every killer among that mutant's
    declared killers, every substring list non-empty and without an empty string."""
    by_id = {m[0]: m for m in MUTANTS}
    errs = []
    for mid, per in EXPECT.items():
        if mid not in by_id:
            errs.append(f"EXPECT names {mid}, which is not a registered mutant")
            continue
        for k, subs in per.items():
            if k not in by_id[mid][4]:
                errs.append(f"EXPECT {mid} names {k}, which is not among {mid}'s declared killers")
            if not subs or any(not s for s in subs):
                errs.append(f"EXPECT {mid} {k}: empty substring list or empty substring")
    return errs


# The test kernel's own lines only (red team B1): a ring-3 program's SYS_TRACE line
# `OSX|<id>|user|trace|...|text=...` may carry `|ktest|fail|...` and field strings in its text.
KTEST_LINE = re.compile(r"^OSX\|[0-9a-f]+\|ktest\|")
INVALID_MISS = "the mutant is invalid, so its declared kill was not shown"


def kill_evidence(out: str, env, tid, target, host: bool):
    """What a FAIL of `tid` leaves to judge the kill by, read before the scratch is emptied: the
    driver's reason and run id from its verdict line, and (guest cases) the test kernel's lines of
    each boot of that run (serial-N.log for a multi-phase case, serial.log otherwise). A missing
    log gives no lines, never an error."""
    if host:
        m = re.search(rf"^{re.escape(tid)}: FAIL run=(\S+)", out, re.M)
        return {"reason": "host: the runner reported failing tests and the case passes on the clean checkout",
                "run": m.group(1) if m else "", "lines": []}
    hits = re.findall(rf"^{re.escape(tid)} {re.escape(target)}: FAIL \((.*)\) run=(\S+)\s*$", out, re.M)
    reason, run = hits[-1] if hits else ("", "")
    lines = []
    scratch = env.get("NAWAH_SCRATCH_EVIDENCE")
    if scratch and run and "/" not in run and run not in (".", ".."):
        d = Path(scratch) / run
        boots = sorted(d.glob("serial-*.log"), key=lambda p: (len(p.name), p.name)) or [d / "serial.log"]
        for p in boots:
            try:
                text = p.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            kept = [l[:KILL_LINE_CHARS] for l in (x.rstrip("\r") for x in text.splitlines()) if KTEST_LINE.match(l)]
            lines += kept[-KILL_LINES:]
    return {"reason": reason[:KILL_REASON_CHARS], "run": run, "lines": lines}


def expected_misses(mid, results):
    """The declared expectations of `mid` that its kills do not show (killer and substring)."""
    missed = []
    for k, subs in EXPECT.get(mid, {}).items():
        ev = KILLS.get(k)
        if results.get(k) != "FAIL" or ev is None:
            missed.append(f"{k}: did not FAIL ({results.get(k, 'not run')})")
            continue
        hay = ev["reason"] + "\n" + "\n".join(ev["lines"])
        missed += [f"{k}: {s!r} not in its reason or kept lines" for s in subs if s not in hay]
    return missed


def run_killers(wt: Path, env, target, killers, early_exit=False):
    """Returns (killed_by: list, results: {test_id: PASS|FAIL|SKIPPED|ERROR}). Every case runs
    through its suite entry (the strong oracle); a missing artifact (exit 20) is SKIPPED and a
    lab failure (QEMU died, LAB_ERROR) is ERROR — neither is a kill. With early_exit the run
    stops at the first FAIL (one kill is enough): the fairness sweep over ~140 cases need not
    finish once a mutant is caught, which is most of a surviving-mutant run's cost."""
    results = {}
    for tid in killers:
        suite = suite_of(target, tid)
        host_suite = None
        if suite is None:
            # A host case (libui's unit tests, the text conformance suites, the tooling checks)
            # runs on the worktree's files through the clean driver; it knows its suite.
            host_suite = host_suite_of(wt, tid)
            if host_suite is None:
                results[tid] = "SKIPPED"
                continue
            r = sh(PYPROJ + ["test", "--target", "host", "--suite", host_suite, "--only", tid], wt, env)
        else:
            r = sh(PYPROJ + ["test", "--target", target, "--suite", suite, "--only", tid], wt, env)
        if r.returncode == 0:
            results[tid] = "PASS"
        elif host_suite is not None and not (runner_reported_failures(r.stdout, env) and passes_clean(env, host_suite, tid)):
            # Not caused by the mutant (see RUNNER_FAILED): never a kill.
            results[tid] = "ERROR"
        elif r.returncode == 20 or "no artifact" in r.stdout:
            results[tid] = "SKIPPED"
        elif "LAB_ERROR" in r.stdout:
            # The emulator died twice: no verdict on the mutant from this case (never a kill).
            results[tid] = "ERROR"
        elif host_suite is None and not (r.returncode == 1 and re.search(
                rf"^{re.escape(tid)} {re.escape(target)}: FAIL\b.* run=\S+", r.stdout, re.M)):
            # A guest kill is project.py's own FAIL verdict for this case (rc 1); an internal error
            # (rc 60: no QEMU or OVMF, unknown case ids) is never a kill (WP-90 audit).
            results[tid] = "ERROR"
        else:
            results[tid] = "FAIL"
            KILLS[tid] = kill_evidence(r.stdout, env, tid, target, host_suite is not None)
            if early_exit:
                break
    return [t for t, v in results.items() if v == "FAIL"], results


def all_cases(target):
    t = json.loads((REPO / "platform" / target / "target.json").read_text())
    ids = ["TST-M1-BOOT"]
    for cases in t["suites"].values():
        ids += [c["id"] for c in cases if c["id"] not in ("TST-M1-BOOT",)]
    return ids


def harness_env(base, wt: Path, scratch: Path):
    """The killers' environment: the worktree as NAWAH_ROOT, scratch evidence, the per-case QEMU
    timeout, and no CARGO_TARGET_DIR, so the worktree and the clean checkout each build in their
    own target/ (a shared one let the clean run reuse a mutated build, WP-90), nor NAWAH_GATE_SHARDS,
    which would turn a killer's own run of a gate into a merge (L-023, WP-152)."""
    env = {k: v for k, v in base.items() if k not in ("CARGO_TARGET_DIR", GATE_SHARDS_ENV)}
    env.update(NAWAH_ROOT=str(wt), NAWAH_SCRATCH_EVIDENCE=str(scratch), NAWAH_QEMU_TIMEOUT_S=str(MUTANT_CASE_TIMEOUT_S))
    return env


def gate_verdict(report) -> bool:
    """The gate's verdict (WP-90): kill ratio >= THRESHOLD over a non-empty set of valid mutants,
    no surviving SECURITY mutant, and no invalid SECURITY mutant (an anchor that no longer matches
    or a mutant that does not build would otherwise leave the SECURITY rule silently)."""
    report["surviving_security"] = [m for m in report["survived"] if security_of(m)]
    report["invalid_security"] = [m for m in report["invalid"] if security_of(m)]
    return bool(report["ratio"] >= THRESHOLD and report["valid"] and not report["surviving_security"]
                and not report["invalid_security"] and not report.get("expected_missed")
                and not report.get("expect_errors"))


def parse_shard(spec: str):
    """`k/N` as (k, N): two plain decimal numbers with 1 <= k <= N; anything else is a ValueError."""
    m = re.fullmatch(r"([1-9][0-9]*)/([1-9][0-9]*)", spec)
    if not m or int(m.group(1)) > int(m.group(2)):
        raise ValueError(f"--shard {spec!r} is not k/N with 1 <= k <= N")
    return int(m.group(1)), int(m.group(2))


def shard_arg(spec: str):
    try:
        return parse_shard(spec)
    except ValueError as ex:
        raise argparse.ArgumentTypeError(str(ex))


def in_shard(mid: str, k: int, n: int) -> bool:
    """Whether mutant `mid` is in shard k of n (WP-98): a rule on the id alone, the same on every
    runner and stable as the list grows."""
    return int(mid[1:]) % n == k - 1


def selection(stage=None, only=None, shard=None) -> list:
    """The MUTANTS entries a run takes, in their order: of `stage`, of `only` (a list of ids) and
    of `shard` ((k, N)), each when given."""
    return [m for m in MUTANTS if (not only or m[0] in only) and (not stage or stage_of(m[0]) == stage)
            and (shard is None or in_shard(m[0], *shard))]


def shard_report(report_rel: str, k: int, n: int) -> str:
    """Where shard k of n writes its report: beside the gate's report, in <stem>.shards/."""
    p = Path(report_rel)
    return (p.parent / f"{p.stem}.shards" / f"shard-{k}-of-{n}.json").as_posix()


def run_identity() -> dict:
    """The run a shard report belongs to: the CI run id, attempt and sha when GITHUB_RUN_ID is set,
    else the checkout's git HEAD (an empty value is no identity; the merge refuses it)."""
    env = os.environ
    if env.get("GITHUB_RUN_ID"):
        return {"github_run_id": env.get("GITHUB_RUN_ID", ""), "github_run_attempt": env.get("GITHUB_RUN_ATTEMPT", ""),
                "github_sha": env.get("GITHUB_SHA", "")}
    r = subprocess.run(["git", "rev-parse", "HEAD"], cwd=REPO, capture_output=True, text=True)
    return {"git_head": r.stdout.strip() if r.returncode == 0 else ""}


def summarize(report) -> None:
    """A run's totals from its decided entries (a full run, a shard, or the union of the shards):
    counted from the entries, never taken from another report's totals."""
    # An invalid mutant (anchor gone, does not compile or build) with EXPECT never showed its
    # declared kill (red team B3): expected_missed on every path that marks it invalid, so a
    # non-SECURITY one cannot leave its expectation unjudged while the ratio passes.
    for m in report["mutants"]:
        if m["status"] == "invalid" and m["id"] in EXPECT and not m.get("expected_missed"):
            m["expected_missed"] = [INVALID_MISS]
            print(f"{m['id']}: expected_missed {INVALID_MISS}")
    valid = [m for m in report["mutants"] if m["status"] in ("killed", "survived")]
    killed = [m for m in valid if m["status"] == "killed"]
    ratio = len(killed) / len(valid) if valid else 0.0
    report.update(valid=len(valid), killed=len(killed), survived=[m["id"] for m in valid if m["status"] == "survived"],
                  declared_killers_missed=[m["id"] for m in report["mutants"] if m.get("declared_killers_missed")],
                  expected_missed=[m["id"] for m in report["mutants"] if m.get("expected_missed")],
                  invalid=[m["id"] for m in report["mutants"] if m["status"] == "invalid"], ratio=round(ratio, 4),
                  finished=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()))


def print_entry(e) -> None:
    """A decided mutant's line, then its kept kill evidence and its missed expectations indented."""
    if e.get("status") == "invalid":
        print(f"{e.get('id')}: INVALID ({e.get('note', '')})")
    else:
        print(f"{e.get('id')}: {'killed by ' + ','.join(e['killed_by']) if e.get('killed_by') else 'SURVIVED'} [{e.get('seconds')}s] ({e.get('note', '')})")
        for k, ev in (e.get("kills") or {}).items():
            print(f"  {k}: {ev['reason']} run={ev['run']}")
            for line in ev["lines"]:
                print(f"    {line}")
    for m_ in e.get("expected_missed") or []:
        print(f"  expected_missed {m_}")


def verdict_line(report, verdict, rel, prefix="") -> str:
    v, k, errs = report["valid"], report["killed"], report.get("expect_errors")
    return (f"\n{prefix}{'OK' if verdict else 'FAIL'}: {k}/{v} valid mutants killed ({(k / v if v else 0.0):.1%}, threshold {THRESHOLD:.0%}); "
            f"survived={report['survived']}; surviving_security={report['surviving_security']}; invalid={report['invalid']}; "
            f"invalid_security={report['invalid_security']}; declared_killers_missed={report['declared_killers_missed']}; "
            f"expected_missed={report['expected_missed']}" + (f"; EXPECT errors: {errs}" if errs else "") + f"; report={rel}")


class MergeRefused(Exception):
    """A set of shard reports the merge does not judge; the message names why."""


def merge_shards(report_rel, n, stage=None, only=None, target="pc-qemu"):
    """The gate's report over the union of its n shard reports, summarized and judged by
    gate_verdict as a full run's is (WP-98): returns (report, verdict). Raises MergeRefused, judging
    nothing, unless the set is exactly the stage's mutants decided once by this very run: every one
    of the n reports there, each naming its own k/n, this run's identity and target and the rule's
    selection for it, holding only ids of that selection, none twice across the set, every one
    decided; and their union exactly the mutants of `stage` (and `only`). Valid and killed are
    counted over the union; no shard's ratio, list or verdict is taken."""
    me = run_identity()
    if not me or not all(me.values()):
        raise MergeRefused(f"the merging run has no run identity ({me})")
    want = [m[0] for m in selection(stage, only)]
    reports, entries, where = [], {}, {}
    for k in range(1, n + 1):
        rel = shard_report(report_rel, k, n)
        p = REPO / rel
        if not p.is_file():
            raise MergeRefused(f"shard {k}/{n} is missing ({rel})")
        try:
            r = json.loads(p.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            r = None
        if not (isinstance(r, dict) and isinstance(r.get("shard"), dict) and isinstance(r.get("mutants"), list)
                and all(isinstance(e, dict) for e in r["mutants"])):
            raise MergeRefused(f"{rel} is not a shard report")
        named = (r["shard"].get("k"), r["shard"].get("n"))
        if named != (k, n):
            raise MergeRefused(f"{rel} names shard {named[0]}/{named[1]}, not {k}/{n}")
        if r.get("run") != me:
            raise MergeRefused(f"shard {k}/{n} names run {r.get('run')}, not this run's {me}")
        if r.get("target") != target:
            raise MergeRefused(f"shard {k}/{n} names target {r.get('target')!r}, not {target!r}")
        sel = [m[0] for m in selection(stage, only, (k, n))]
        if r["shard"].get("selected") != sel:
            raise MergeRefused(f"shard {k}/{n} selected {r['shard'].get('selected')}, the rule selects {sel}")
        for e in r["mutants"]:
            mid = e.get("id")
            if mid not in sel:
                raise MergeRefused(f"{mid} in shard {k}/{n} is not in its selection")
            if mid in where:
                raise MergeRefused(f"{mid} is decided twice (shard {where[mid]}/{n} and shard {k}/{n})")
            where[mid], entries[mid] = k, e
        undecided = [mid for mid in sel if entries.get(mid, {}).get("status") not in DECIDED]
        if undecided:
            raise MergeRefused(f"shard {k}/{n} is truncated: {len(sel) - len(undecided)} of its {len(sel)} mutants decided (not: {undecided})")
        if r["shard"].get("complete") is not True:
            raise MergeRefused(f"shard {k}/{n} did not finish (its report never says complete)")
        reports.append((k, rel, r))
    if set(where) != set(want):
        raise MergeRefused(f"the shards' union is not the stage's mutants (missing {sorted(set(want) - set(where))}, "
                           f"extra {sorted(set(where) - set(want))})")
    merged = {"threshold": THRESHOLD, "target": target, "mutants": [entries[mid] for mid in want if mid in entries],
              "started": min(str(r.get("started", "")) for _, _, r in reports), "run": me,
              "merged": {"n": n, "rule": SHARD_RULE, "env": f"{GATE_SHARDS_ENV}={n}",
                         "shards": [{"k": k, "report": rel, "mutants": len(r["mutants"]), "started": r.get("started"),
                                     "finished": r.get("finished")} for k, rel, r in reports]}}
    errs = list(dict.fromkeys(expect_errors() + [str(e) for _, _, r in reports for e in (r.get("expect_errors") or [])]))
    if errs:
        merged["expect_errors"] = errs
    summarize(merged)
    verdict = gate_verdict(merged)
    return merged, verdict


def merge_main(a, raw: str) -> int:
    """NAWAH_GATE_SHARDS=N: the gate's command merges its N shard reports (WP-98). It runs no
    mutant and never falls back to a full run; a refusal prints its reason, no verdict line, and
    leaves no report (an older one is removed first)."""
    (REPO / a.report).unlink(missing_ok=True)
    try:
        if not re.fullmatch(r"[1-9][0-9]*", raw):
            raise MergeRefused(f"{GATE_SHARDS_ENV}={raw!r} is not a shard count (a whole number >= 1)")
        if a.shard or a.check:
            raise MergeRefused(f"{GATE_SHARDS_ENV} is set: a merge takes neither --shard nor --check")
        n = int(raw)
        print(f"merge of {n} shard reports ({GATE_SHARDS_ENV}={n}, rule {SHARD_RULE}) from {Path(shard_report(a.report, 1, n)).parent.as_posix()}/")
        report, verdict = merge_shards(a.report, n, a.stage, a.only.split(",") if a.only else None, a.target)
    except MergeRefused as ex:
        print(f"merge refused: {ex}; no verdict")
        return MERGE_REFUSED
    for sh_ in report["merged"]["shards"]:
        print(f"shard {sh_['k']}/{n}: {sh_['report']}, {sh_['mutants']} mutants, started {sh_['started']}, finished {sh_['finished']}")
    for e in report["mutants"]:
        print_entry(e)
    _write_report(a.report, report)
    print(verdict_line(report, verdict, a.report))
    return 0 if verdict else 1


def add_worktree(wt: Path) -> None:
    """The run's worktree of HEAD with every top-level tree but evidence/ (WP-130, RSK-038): no
    killer reads evidence/ (each writes to the scratch evidence), and a full checkout of it took
    11 GB on disk on 2026-11-15. The index of the worktree lists evidence/ as deleted; reset()
    looks at the trees a mutant may touch only."""
    subprocess.run(["git", "worktree", "add", "-q", "--detach", "--no-checkout", str(wt), "HEAD"], cwd=REPO, check=True)
    names = subprocess.run(["git", "ls-tree", "-z", "--name-only", "HEAD"], cwd=wt, check=True,
                           capture_output=True, text=True).stdout.split("\0")
    subprocess.run(["git", "checkout", "-q", "HEAD", "--"] + [n for n in names if n and n != "evidence"], cwd=wt, check=True)


def hold_lock(path: Path):
    """The run's lock, held until the file is closed or the process dies (the kernel releases a
    flock on SIGKILL too, when no cleanup of the run's own runs)."""
    f = open(path, "w")
    if fcntl is not None:
        fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
    return f


def lock_held(path: Path) -> bool:
    """Whether a live run holds the lock at `path`; a missing lock file is no live run's. Without
    flock every lock reads held."""
    if fcntl is None:
        return True
    try:
        f = open(path, "rb")
    except OSError:
        return False
    with f:
        try:
            fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            return True
        return False


def remove_stale_worktrees() -> list:
    """At start, the leftovers of a run killed before its cleanup (WP-130, RSK-038): every linked
    worktree git lists for REPO at <TMP_ROOT>/nawah-mutants-*/<name>, whose run's lock no live run
    holds, is removed with its temporary directory (`git worktree remove --force` also drops the
    registration of one whose directory is gone, so no `git worktree prune` runs). Any other
    worktree stays."""
    out = subprocess.run(["git", "worktree", "list", "--porcelain"], cwd=REPO, capture_output=True, text=True).stdout
    paths = [Path(l[len("worktree "):]) for l in out.splitlines() if l.startswith("worktree ")][1:]
    root = Path(TMP_ROOT).resolve()
    removed = []
    for p in paths:
        tmp = p.parent
        if tmp.parent.resolve() != root or not tmp.name.startswith(PREFIX):
            continue
        if lock_held(tmp / "lock"):
            continue
        subprocess.run(["git", "worktree", "remove", "--force", str(p)], cwd=REPO, capture_output=True)
        shutil.rmtree(tmp, ignore_errors=True)
        removed.append(p)
        print(f"removed the worktree of a stopped run: {p}")
    return removed


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--target", default="pc-qemu")
    ap.add_argument("--report", default="build/mutants-report.json")
    ap.add_argument("--only", help="comma-separated mutant ids")
    ap.add_argument("--stage", choices=list(STAGES), help="run only the mutants of one gate (M01-M29 = M2, M30-M49 = M3, M50-M81 = M4, M82-M129 = M5, M130.. = M6)")
    ap.add_argument("--check", action="store_true", help="apply/revert each patch and cargo check on the host target only")
    ap.add_argument("--shard", type=shard_arg, metavar="k/N", help="run shard k of N of the selected mutants (int(id[1:]) mod N == k-1) "
                    "and write the report to <report stem>.shards/shard-k-of-N.json; NAWAH_GATE_SHARDS=N merges the N reports (WP-98)")
    a = ap.parse_args()
    gate_shards = os.environ.get(GATE_SHARDS_ENV)
    if gate_shards is not None:
        return merge_main(a, gate_shards)
    only = a.only.split(",") if a.only else None
    mutants = selection(a.stage, only, a.shard)
    report_rel = shard_report(a.report, *a.shard) if a.shard else a.report
    prefix = f"shard {a.shard[0]}/{a.shard[1]}: " if a.shard else ""
    remove_stale_worktrees()
    tmp = Path(tempfile.mkdtemp(prefix=PREFIX, dir=TMP_ROOT))
    lock = hold_lock(tmp / "lock")
    wt = tmp / "wt"
    scratch = tmp / "scratch-evidence"
    report = {"threshold": THRESHOLD, "target": a.target, "mutants": [], "started": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    if a.shard:
        # The shard's identity (WP-98): the merge refuses a report of another shard, selection or run.
        report["shard"] = {"k": a.shard[0], "n": a.shard[1], "rule": SHARD_RULE, "stage": a.stage, "only": only,
                           "selected": [m[0] for m in mutants]}
        report["run"] = run_identity()
        print(f"{prefix}{len(mutants)} mutants ({SHARD_RULE}) of run {report['run']}: {','.join(report['shard']['selected'])}")
    bad_expect = expect_errors()
    for e in bad_expect:
        print(e)
    if bad_expect:
        report["expect_errors"] = bad_expect
    try:
        scratch.mkdir()
        add_worktree(wt)
        env = harness_env(os.environ, wt, scratch)
        env.setdefault("RUSTUP_TOOLCHAIN", os.environ.get("RUSTUP_TOOLCHAIN", ""))
        if not env["RUSTUP_TOOLCHAIN"]:
            del env["RUSTUP_TOOLCHAIN"]
        for m in mutants:
            mid, rel, old, new, killers, note = m
            t0 = time.time()
            entry = {"id": mid, "file": rel, "note": note, "killers": killers, "security": security_of(mid)}
            reset(wt)
            try:
                apply(wt, m)
            except RuntimeError as ex:
                entry.update(status="invalid", reason=str(ex)); report["mutants"].append(entry); print(f"{mid}: INVALID ({ex})"); continue
            if a.check:
                crate = crate_of(rel)
                if crate is None:
                    cmd = ["cargo", "check", "--offline", "--manifest-path", "kernel/Cargo.toml", "--target", "x86_64-unknown-linux-gnu",
                           "--features", "ktest", "--target-dir", str(tmp / "check-target")]
                else:
                    cmd = ["cargo", "check", "--offline", "--profile", "app", "-p", crate, "--target", "x86_64-unknown-linux-gnu",
                           "--target-dir", str(tmp / "check-target")]
                r = sh(cmd, wt, dict(env, NAWAH_BUILD_ID="mutcheck"))
                ok = r.returncode == 0
                entry.update(status="compiles" if ok else "invalid", seconds=round(time.time() - t0, 1))
                if not ok:
                    entry["reason"] = r.stdout[-1500:]
                report["mutants"].append(entry)
                print(f"{mid}: {'compiles' if ok else 'DOES NOT COMPILE'} ({note})")
                continue
            benv = dict(env, NAWAH_BUILD_ID=mutant_build_id(mid), NAWAH_OUT=str(wt / "build" / a.target),
                        NAWAH_APPS_DIR=str(wt / "build" / a.target / "apps"))
            need_release = needs_release(a.target, killers)
            out_dir = wt / "build" / a.target

            def build_image():
                """The mutant's apps, test image and (when a killer boots it) release image. The
                images a previous mutant left are removed first (the harness's own outputs only),
                so a guest case never boots another mutant's kernel."""
                for name in ("NAWAH-KTEST.EFI", "NAWAH.EFI", "NAWAH-NEG.EFI", "build-id.txt"):
                    (out_dir / name).unlink(missing_ok=True)
                shutil.rmtree(out_dir / "apps", ignore_errors=True)
                (out_dir / "apps").mkdir(parents=True, exist_ok=True)
                steps = [app_step(n) for n in APPS] + [(KTEST_STEP, KTEST_OUT, "NAWAH-KTEST.EFI")]
                if need_release:
                    steps.append((RELEASE_STEP, RELEASE_OUT, "NAWAH.EFI"))
                for step, out, name in steps:
                    r = sh(step, wt, benv, timeout=1800)
                    if r.returncode != 0:
                        entry["reason"] = r.stdout[-2000:]
                        return False
                    shutil.copy(wt / out, out_dir / name)
                (out_dir / "build-id.txt").write_text(benv["NAWAH_BUILD_ID"] + "\n")
                return True

            built = needs_image(a.target, rel, killers)
            entry["image_built"] = built
            if built and not build_image():
                entry.update(status="invalid", seconds=round(time.time() - t0, 1)); report["mutants"].append(entry)
                print(f"{mid}: INVALID (does not build) ({note})"); continue
            KILLS.clear()
            killed_by, results = run_killers(wt, env, a.target, killers)
            missed = expected_misses(mid, results)
            declared_miss = not killed_by
            if not killed_by and not built and not is_tooling(rel):
                # A source mutant its host killers missed: the sweep below boots its image.
                built = entry["image_built"] = build_image()
                if not built:
                    entry.update(status="invalid", results=results, seconds=round(time.time() - t0, 1)); report["mutants"].append(entry)
                    print(f"{mid}: INVALID (does not build) ({note})"); _write_report(report_rel, report); continue
            if not killed_by and built:
                # Be fair before declaring a survivor: build the remaining artifacts and run
                # everything the suites have.
                rest = [c for c in all_cases(a.target) if c not in killers]
                for step, out, name in ((RELEASE_STEP, RELEASE_OUT, "NAWAH.EFI"), (NEG_STEP, NEG_OUT, "NAWAH-NEG.EFI")):
                    if (wt / "build" / a.target / name).exists() and name == "NAWAH.EFI" and need_release:
                        continue
                    r = sh(step, wt, benv, timeout=1800)
                    if r.returncode == 0:
                        shutil.copy(wt / out, wt / "build" / a.target / name)
                more_killed, more = run_killers(wt, env, a.target, rest, early_exit=True)
                results.update(more); killed_by = more_killed
            if declared_miss:
                # Keep the scratch evidence (serial logs) of anything that escaped its declared
                # killers, so the report can be audited.
                keep = REPO / "build" / "mutants-scratch" / mid
                if keep.exists():
                    shutil.rmtree(keep)
                shutil.copytree(scratch, keep)
                entry["declared_killers_missed"] = True
            for d in scratch.iterdir():
                shutil.rmtree(d, ignore_errors=True)
            entry.update(status="killed" if killed_by else "survived", killed_by=killed_by, results=results,
                         seconds=round(time.time() - t0, 1), kills=dict(KILLS))
            if missed:
                entry["expected_missed"] = missed
            report["mutants"].append(entry)
            print_entry(entry)
            _write_report(report_rel, report)
    finally:
        try:
            if wt.exists():
                reset(wt)
        finally:
            subprocess.run(["git", "worktree", "remove", "--force", str(wt)], cwd=REPO)
            shutil.rmtree(tmp, ignore_errors=True)
            lock.close()
    summarize(report)
    if a.shard:
        # Written only here, after the finally block: a shard that raised in its last reset or was
        # stopped after its last mutant never says it finished, and the merge refuses it (WP-98).
        report["shard"]["complete"] = True
    _write_report(report_rel, report)
    if a.check:
        bad = [m["id"] for m in report["mutants"] if m["status"] == "invalid"]
        ok = not bad and not bad_expect
        print(f"\n{'OK' if ok else 'FAIL'}: {len(report['mutants']) - len(bad)}/{len(report['mutants'])} mutants apply and type-check" + (f"; invalid: {bad}" if bad else "")
              + (f"; EXPECT errors: {bad_expect}" if bad_expect else ""))
        return 0 if ok else 1
    verdict = gate_verdict(report)
    _write_report(report_rel, report)
    # A shard's line is its own mutants' (prefixed, so never project.py's PASS marker); the gate's
    # verdict over every shard is the merge's.
    print(verdict_line(report, verdict, report_rel, prefix))
    return 0 if verdict else 1


if __name__ == "__main__":
    sys.exit(main())
