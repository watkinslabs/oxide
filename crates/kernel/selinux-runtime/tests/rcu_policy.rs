//! Concurrency contract of the live security server.
//!
//! Checks read the published policy inside RCU read-side sections and never
//! wait on the writer; the writer publishes a complete replacement by pointer
//! swap and frees the old version only after every reader that could hold it
//! has passed a quiescent state.
//!
//! Each thread plays one CPU: it registers a CPU number with the grace-period
//! machinery and reports a quiescent state between read-side sections, as a
//! context switch would. A thread parked inside a section therefore holds back
//! every grace period, exactly as a preempted-off CPU does.

use std::cell::Cell;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc;
use std::sync::{Mutex, MutexGuard, OnceLock};
use std::time::Duration;

use selinux::uapi::classmap::{class_by_name, perm_bit};
use selinux::{BootConfig, Engine, Enforcing, StagedPolicy};
use selinux_runtime::{install, policy_seq, with, PolicyWriter};

const CPU_WORDS: usize = sync::MAX_CPUS.div_ceil(64);
/// CPU 0 is the writer and the test driver; it is always online.
static ONLINE: AtomicU64 = AtomicU64::new(1);

thread_local! { static CPU: Cell<usize> = const { Cell::new(0) }; }

fn cur_cpu() -> usize { CPU.with(Cell::get) }
fn online() -> [u64; CPU_WORDS] {
    let mut mask = [0u64; CPU_WORDS];
    mask[0] = ONLINE.load(Ordering::Acquire);
    mask
}

/// Bring the calling thread online as `cpu`. # C: O(1)
fn cpu_up(cpu: usize) {
    CPU.with(|c| c.set(cpu));
    sync::note_qs();
    ONLINE.fetch_or(1 << cpu, Ordering::AcqRel);
}

/// Take the calling thread offline after its last section. # C: O(1)
fn cpu_down() {
    sync::note_qs();
    ONLINE.fetch_and(!(1u64 << cur_cpu()), Ordering::AcqRel);
}

/// `with`, followed by the quiescent state the CPU passes on leaving it.
fn check<R>(f: impl FnOnce(&selinux_runtime::Live) -> R) -> R {
    let r = with(f).expect("installed");
    sync::note_qs();
    r
}

const ALLOWS: bool = true;
const DENIES: bool = false;

fn image(allow_setsched: bool) -> Vec<u8> { selinux::test_policy::scheduler(allow_setsched) }

static SERIAL: Mutex<()> = Mutex::new(());
static WRITER: OnceLock<Mutex<PolicyWriter>> = OnceLock::new();

/// Serialise the tests and leave policy A (`setsched` allowed) loaded.
fn setup() -> (MutexGuard<'static, ()>, MutexGuard<'static, PolicyWriter>) {
    let serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let writer = WRITER.get_or_init(|| {
        sync::set_cpu_hooks(cur_cpu, online);
        assert!(install(BootConfig { enabled: true, enforcing: Some(Enforcing::Enforcing) }));
        Mutex::new(PolicyWriter::claim().expect("the one writer"))
    });
    let mut writer = writer.lock().unwrap_or_else(|e| e.into_inner());
    writer.load(StagedPolicy::parse(&image(ALLOWS)).unwrap()).expect("policy A loads");
    (serial, writer)
}

fn process() -> u16 { class_by_name("process").unwrap() }
fn setsched() -> u32 { perm_bit(process(), "setsched").unwrap() }
/// The user domain: the fixture's only initial SID.
const USER: u32 = 1;

/// Whether the published policy grants `setsched`, computed against the
/// tables and SID table of one version, with that version's sequence number.
fn decision(s: &selinux_runtime::Live) -> (u32, bool) {
    s.with_policy(|t, sidtab| {
        let avd = selinux::services::compute_av(&t.db, &t.map, sidtab, USER, USER, process(),
                                                 t.seqno);
        (t.seqno, avd.allowed & setsched() != 0)
    }).expect("a policy is loaded")
}

/// Park a reader on `cpu` inside one read-side section; it reports the
/// published decision it saw, then waits for `release`.
fn park_reader(cpu: usize, seen: mpsc::Sender<(u32, bool)>, release: mpsc::Receiver<()>,
               recheck: mpsc::Sender<(u32, bool)>) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        cpu_up(cpu);
        with(|s| {
            let before = decision(s);
            // Hold the version itself, not just an answer computed from it.
            let held = s.tables().expect("policy");
            let fingerprint = |t: &selinux::PolicyTables| (t.seqno, t.db.version,
                t.db.symbols.classes.len(), t.db.symbols.bools.len());
            let first = fingerprint(held);
            seen.send(before).unwrap();
            release.recv().unwrap();
            // Its replacement is published by now; the held version must still
            // read back whole.
            assert_eq!(fingerprint(held), first, "the held version is intact");
            recheck.send((held.seqno, before.1)).unwrap();
        }).unwrap();
        cpu_down();
    })
}

#[test]
fn a_check_never_waits_on_a_load_in_progress() {
    let (_serial, mut writer) = setup();
    let (seen_tx, seen) = mpsc::channel();
    let (release_tx, release) = mpsc::channel();
    let (recheck_tx, _recheck) = mpsc::channel();
    let reader = park_reader(1, seen_tx, release, recheck_tx);
    seen.recv().unwrap();

    // The load publishes B, then waits for the parked reader's grace period:
    // it is IN PROGRESS, holding the one writer, for as long as the reader is
    // parked.
    let loading = AtomicBool::new(true);
    let (done_tx, done) = mpsc::channel();
    let (checked_tx, checked) = mpsc::channel();
    std::thread::scope(|scope| {
        let w: &mut PolicyWriter = &mut writer;
        let loading = &loading;
        scope.spawn(move || {
            w.load(StagedPolicy::parse(&image(DENIES)).unwrap()).expect("policy B loads");
            loading.store(false, Ordering::Release);
            done_tx.send(()).unwrap();
        });
        let start_seq = policy_seq();
        scope.spawn(move || {
            // The checker stays on CPU 0 with the writer: its sections all end
            // before the parked reader is released, so it never needs to hold
            // back the grace period, and a checker that wrongly waited on the
            // writer cannot wedge the test, only fail it.
            // Wait for B to be published: from here the load is past its swap
            // and waiting on the parked reader's grace period.
            while check(decision).0 == start_seq { std::thread::yield_now(); }
            // Checks of every kind: a cached permission check, a decision, a
            // SID allocation (which meets the retired table's freeze and
            // retries against the published one) and a rendering.
            let mut answers = Vec::new();
            for _ in 0..64 {
                let v = with(|s| s.has_perm(USER, USER, process(), setsched())).unwrap();
                let sid = with(|s| s.context_to_sid("user_u:object_r:file_t:s0")).unwrap().expect("sid");
                let text = check(|s| s.sid_to_context(sid)).expect("render");
                answers.push((v.allowed, text));
            }
            checked_tx.send(answers).unwrap();
        });
        let answers = checked.recv_timeout(Duration::from_secs(5));
        let load_was_pending = loading.load(Ordering::Acquire);
        release_tx.send(()).unwrap();
        done.recv().unwrap();
        let answers = answers.expect("checks completed while the load was still in progress");
        assert!(load_was_pending, "the load was still waiting on the parked reader");
        assert!(answers.iter().all(|(_, text)| text == "user_u:object_r:file_t:s0"));
        assert!(!answers.last().unwrap().0, "the published policy B refuses setsched");
    });
    reader.join().unwrap();
}

#[test]
fn a_reader_keeps_its_version_across_a_swap_and_the_old_version_outlives_it() {
    let (_serial, mut writer) = setup();
    let (seen_tx, seen) = mpsc::channel();
    let (release_tx, release) = mpsc::channel();
    let (recheck_tx, recheck) = mpsc::channel();
    let reader = park_reader(1, seen_tx, release, recheck_tx);
    let (old_seq, old_allows) = seen.recv().unwrap();
    assert!(old_allows, "the reader entered under policy A");

    let finished = AtomicBool::new(false);
    std::thread::scope(|scope| {
        let w: &mut PolicyWriter = &mut writer;
        let finished = &finished;
        let load = scope.spawn(move || {
            w.load(StagedPolicy::parse(&image(DENIES)).unwrap()).expect("policy B loads");
            finished.store(true, Ordering::Release);
        });
        // New sections see B as soon as it is published...
        let mut published = None;
        for _ in 0..5000 {
            let now = check(decision);
            if now.0 != old_seq { published = Some(now); break; }
            std::thread::sleep(Duration::from_millis(1));
        }
        // ...while the old version is not freed: the load cannot finish.
        std::thread::sleep(Duration::from_millis(200));
        let freed_early = finished.load(Ordering::Acquire);
        release_tx.send(()).unwrap();
        let reread = recheck.recv().unwrap();
        load.join().unwrap();
        assert_eq!(published, Some((old_seq + 1, DENIES)), "B published while A is still read");
        assert!(!freed_early, "the replaced version outlived the section reading it");
        assert_eq!(reread, (old_seq, ALLOWS));
        assert!(finished.load(Ordering::Acquire), "the load completes once the reader quiesces");
    });
    reader.join().unwrap();
}

#[test]
fn cache_insertions_under_contention_lose_nothing() {
    let (_serial, _writer) = setup();
    with(|s| s.set_avc_threshold(u32::MAX)).unwrap();
    let classes: Vec<u16> = (1..=u16::MAX).map_while(|c| selinux::uapi::classmap::class_def(c)
        .map(|_| c)).collect();
    let sids: Vec<u32> = std::iter::once(USER).chain(["user_u:object_r:file_t:s0"].iter()
        .map(|c| with(|s| s.context_to_sid(c)).unwrap().expect("sid"))).collect();
    const THREADS: usize = 8;
    const ROUNDS: usize = 20;
    let lookups = with(|s| s.avc_stats().lookups).unwrap();
    let issued = AtomicUsize::new(0);
    let answers: Vec<Vec<(u32, u32, u16, u32, bool)>> = std::thread::scope(|scope| {
        let workers: Vec<_> = (0..THREADS).map(|i| {
            let (classes, sids, issued) = (&classes, &sids, &issued);
            scope.spawn(move || {
                cpu_up(1 + i);
                let mut out = Vec::new();
                for round in 0..ROUNDS {
                    for &ssid in sids { for &tsid in sids { for &class in classes {
                        let req = 1u32 << ((round + i) % 3);
                        let v = check(|s| s.has_perm(ssid, tsid, class, req));
                        issued.fetch_add(1, Ordering::Relaxed);
                        out.push((ssid, tsid, class, req, v.allowed));
                    } } }
                }
                cpu_down();
                out
            })
        }).collect();
        workers.into_iter().map(|w| w.join().unwrap()).collect()
    });
    let stats = with(|s| s.avc_stats()).unwrap();
    assert_eq!(stats.lookups - lookups, issued.load(Ordering::Relaxed) as u64,
               "every concurrent lookup is counted by the one cache");
    let hash = with(|s| s.avc_hash_stats()).unwrap();
    assert_eq!(stats.allocations - stats.frees, u64::from(hash.entries),
               "the cache's accounting matches what it holds");
    // Every concurrent answer is the answer an uncontended check gives.
    for (ssid, tsid, class, req, allowed) in answers.into_iter().flatten() {
        assert_eq!(check(|s| s.has_perm(ssid, tsid, class, req)).allowed, allowed);
    }
}

#[test]
fn a_load_publishes_a_complete_policy_in_one_step() {
    let (_serial, mut writer) = setup();
    const READERS: usize = 4;
    const LOADS: usize = 40;
    let stop = AtomicBool::new(false);
    // Sequence number each published version carries, and what it decides.
    let expected = Mutex::new(std::collections::HashMap::from([(policy_seq(), ALLOWS)]));
    let failures = AtomicUsize::new(0);
    let observations = AtomicUsize::new(0);
    std::thread::scope(|scope| {
        for i in 0..READERS {
            let (stop, expected, failures, observations) = (&stop, &expected, &failures, &observations);
            scope.spawn(move || {
                cpu_up(1 + i);
                // A SID handed out before or during any load must name the
                // same context in every version a reader can observe.
                let sid = check(|s| s.context_to_sid("user_u:object_r:file_t:s0")).expect("sid");
                while !stop.load(Ordering::Acquire) {
                    let (seq, allows, text) = check(|s| {
                        let (seq, allows) = decision(s);
                        (seq, allows, s.sid_to_context(sid))
                    });
                    let want = expected.lock().unwrap().get(&seq).copied();
                    if want != Some(allows) || text.as_deref() != Ok("user_u:object_r:file_t:s0") {
                        failures.fetch_add(1, Ordering::Relaxed);
                    }
                    observations.fetch_add(1, Ordering::Relaxed);
                }
                cpu_down();
            });
        }
        for k in 0..LOADS {
            let allow = k % 2 == 1;
            expected.lock().unwrap().insert(policy_seq() + 1, allow);
            writer.load(StagedPolicy::parse(&image(allow)).unwrap()).expect("load");
        }
        stop.store(true, Ordering::Release);
    });
    assert!(observations.load(Ordering::Relaxed) > LOADS, "readers ran across the loads");
    assert_eq!(failures.load(Ordering::Relaxed), 0,
               "no reader saw a version whose rules, sequence number and SID table disagree");
}
