# Ext4 correctness work

KI-0974 is closed. The verified parent-group inheritance portion of KI-0094 is merged with the filesystem repair cohort. The broader mount-option issue remains open. The current inventory is 30 items across ext4 and VFS. Critical and missing behavior has priority over performance.

Next command: `tools/issues.sh --show KI-0022`. The retained-root corruption issue needs a baseline and post-shutdown independent media comparison. Use disposable overlays.
