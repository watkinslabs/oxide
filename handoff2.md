# Ext4 correctness work

KI-0022 is closed on C1598: cached root/home admission rejects nojournal or error-marked media before QEMU opens it. Focused final-deactivation, recovery and independent-media checks pass. The verified parent-group portion of KI-0094 is merged; its broader option surface remains open. The current inventory is 29 items across ext4 and VFS. Critical and missing behavior precedes performance.

Next command: `tools/issues.sh --show KI-0017`. Reconcile the historical journalled-root EIO report against the current journal/recovery owner and retained evidence before changing code.
