# Wine conformance matrix

Status: MEASURED 2026-12-07. Suite: Wine conformance tests (Wine version 11.16), x86_64 PE, per-unit timeout 120s, 4 modules in parallel. oxide = one headless gnome boot, native PE start; baseline = same build on host Linux (Xvfb). Raw logs: /home/nd/oxide/lane-scratch/B4061/boot1.

## 1

Per module. Outcome per unit: pass = exit 0 + summary; fail = failed checks; crash = no parent summary or abnormal exit; timeout = per-unit deadline; not-run = never reached.

| Module | Units | oxide pass | fail | crash | timeout | not-run | oxide failed checks | base pass | fail | crash | timeout | base failed checks | oxide pass % | base pass % |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| kernel32 | 1 | 0 | 1 | 0 | 0 | 0 | 53 | 1 | 0 | 0 | 0 | 0 | 0% | 100% |
| **total** | 1 | 0 | 1 | 0 | 0 | 0 | 53 | 1 | 0 | 0 | 0 | 0 | 0% | 100% |

Checks executed: oxide 1240 / baseline 1321.

## 2

Oxide-only failures, ranked (1 units; lost units first, then by excess failed checks; top 60).

| # | Unit | oxide | base | +failed checks | files (+fails) | first oxide failure |
|---|---|---|---|---|---|---|
| 1 | kernel32:debugger | fail | pass | 53 | debugger.c:53 | debugger.c:718: Test failed: Timed out waiting for the debugger |

## 3

Oxide-only units per module.

| Module | lost (crash/timeout/not-run) | failing | units |
|---|---|---|---|
| kernel32 | 0 | 1 | debugger(fail) |
