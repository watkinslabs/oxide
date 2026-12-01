# B3693 ARM timer admission reconciliation

KI-1010 recorded an ARM SMP boot where `kernel_init` was runnable on CPU0 but
the boot CPU entered idle with its virtual-timer PPI disabled. The AP path had
owned a separate hard-coded timer enable, so BSP and AP scheduling did not share
one clockevent admission invariant.

Commit `d8d54f634` already unified that lifecycle. GIC bring-up disarms and
registers the level-triggered CNTV PPI before scheduler startup. The GIC-owned
PPI registry is replayed into every AP redistributor. BSP deadline-programmer
installation and AP bring-up then call the same `start_arm_clockevent`, which
requires the local PPI enable bit and an accepted first scheduler deadline
before that CPU can schedule. The timer IRQ rearms the current CPU; global timer
service remains BSP-scoped. The generic idle owner masks interrupts through the
final `need_resched` check, returning to scheduling instead of parking when a
wake is already pending.

This is per-CPU clockevent ownership rather than an ARM-CPU-model workaround or
an ext4 hook: each online CPU enables its banked interrupt and arms its own
deadline source before admitting tasks, while the scheduler remains the sole
deadline authority.

Focused verification on B3693:

- `cargo test -q -p arch-irq virtual_timer_requires_its_local_ppi_and_an_accepted_deadline`
  passed 1/1. A disabled PPI cannot arm; an enabled PPI still requires the
  deadline programmer to accept the first event.
- `cargo test -q -p sched a_wake_before_idle_entry_returns_to_schedule_without_parking`
  passed 1/1. With and without a cpuidle driver, a pending wake performs no
  park/halt and returns with interrupts admitted.
- Retained current-code ARM SMP2 evidence `/tmp/F1650-arm-graphical.log` reached
  `graphical.target`, logged `GNOME Shell started`, completed poweroff, and has
  no panic, watchdog, or SMPCALL-stuck line. This branch does not claim a new
  boot or repeatability campaign.

No production change is warranted. The fixing source is `d8d54f634`; this
branch reconciles the stale ledger and removes the last critical runtime row
from the ext4 work routing.
