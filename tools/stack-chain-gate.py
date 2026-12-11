#!/usr/bin/env python3
"""Named-chain stack gate — worst-case bytes along a call chain the linker cannot see whole.

Third sibling of `frame-size-gate.py` (one frame) and `stack-depth-gate.py`
(every static path). That walker stops at each function pointer, so a chain
that crosses dispatch tables (a win32u ordinal table, `InodeOps::lookup`) is
never summed end to end, and the deepest NT paths are exactly such chains.
KI-1391 was one: a raw win32u call reaching GetDesktopWindow, which builds
the desktop process, whose image load walks a path into an ext4 inode build,
overflowed the 16 KiB task stack into its guard page.

A chain is a list of ANCHORS (demangled identities, exact). Between two
consecutive anchors the connector says how they join:

    ->  the longest DIRECT static path from the previous anchor to this one
        (the walker's own call graph; both ends counted once)
    =>  an INDIRECT call: the previous anchor calls this one through a
        function pointer, so only this anchor's own frame is added
    >>  a DIRECT call edge that must exist: only this anchor's frame is added
        (one exact turn of a recursion, where `->` would take its longest)
    -> *  the deepest static path below the previous anchor (last line only)

The chain's bytes are compared with its recorded budget. A chain that grew
fails; so does an anchor that no longer exists or a `->` with no direct path
(a renamed or restructured chain is dead permission, not a pass).

Spec format (`tools/stack-chains-<arch>.txt`):

    chain <name> <budget-bytes>
    <first anchor>
    -> <anchor>
    => <anchor>
    repeat <n>
    -> <anchor>
    endrepeat
    end

`repeat n` ... `endrepeat` appends its connector lines n times: one nesting
level written once, summed n deep (KI-2346).

Accounting matches `stack-depth-gate.py` (x86_64: return address + pushes +
prologue reservation, summed across stack-clash probes).
"""

import argparse
import importlib.util
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import rust_symbol_identity as rsi        # noqa: E402

_spec = importlib.util.spec_from_file_location("stack_depth_gate", os.path.join(HERE, "stack-depth-gate.py"))
sdg = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(sdg)


def read_chains(path):
    """-> [(name, budget, [(connector, identity), ...])]; the first connector is None."""
    chains, cur, body, times = [], None, None, 0
    with open(path) as f:
        for n, raw in enumerate(f, 1):
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            if line.startswith("chain "):
                _, name, budget = line.split()
                cur, body = (name, int(budget), []), None
            elif line.startswith("repeat "):
                if cur is None or body is not None:
                    raise SystemExit(f"{path}:{n}: repeat outside a chain or nested")
                times, body = int(line.split()[1]), []
            elif line == "endrepeat":
                if body is None or not body:
                    raise SystemExit(f"{path}:{n}: endrepeat without a repeat body")
                cur[2].extend(body * times)
                body = None
            elif body is not None:
                if line[:2] not in ("->", "=>", ">>"):
                    raise SystemExit(f"{path}:{n}: repeat body needs connectors: {line}")
                body.append((line[:2], line[2:].strip()))
            elif line == "end":
                chains.append(cur)
                cur = None
            elif cur is None:
                raise SystemExit(f"{path}:{n}: anchor outside a chain block")
            elif line[:2] in ("->", "=>", ">>"):
                cur[2].append((line[:2], line[2:].strip()))
            elif cur[2]:
                raise SystemExit(f"{path}:{n}: anchor without a connector: {line}")
            else:
                cur[2].append((None, line))
    if cur is not None:
        raise SystemExit(f"{path}: chain {cur[0]} has no `end`")
    return chains


def longest(frames, calls, src, dst):
    """-> (bytes, path) of the longest acyclic direct path src..dst, both counted; (None, []) if none."""
    rev = {}
    for a, bs in calls.items():
        for b in bs:
            rev.setdefault(b, set()).add(a)
    reach, stack = {dst}, [dst]
    while stack:
        for p in rev.get(stack.pop(), ()):
            if p not in reach:
                reach.add(p)
                stack.append(p)
    if src not in reach:
        return None, []
    memo, hop = {}, {}
    # Iterative post-order DFS; a node already on the stack is a back edge and is cut.
    on, work = set(), [(src, False)]
    while work:
        fn, done = work.pop()
        if done:
            on.discard(fn)
            best, nxt = None, None
            if fn == dst:
                best = 0
            else:
                for c in sorted(calls.get(fn, ())):
                    d = memo.get(c)
                    if c in reach and d is not None and (best is None or d > best):
                        best, nxt = d, c
            memo[fn] = None if best is None else frames.get(fn, 0) + best
            hop[fn] = nxt
            continue
        if fn in memo or fn in on:
            continue
        on.add(fn)
        work.append((fn, True))
        if fn != dst:
            for c in sorted(calls.get(fn, ()), reverse=True):
                if c in reach and c not in memo and c not in on:
                    work.append((c, False))
    path, fn = [], src
    while fn is not None:
        path.append(fn)
        fn = hop.get(fn)
    return memo.get(src), path


def deepest(frames, calls, src):
    """-> (bytes, path) of the deepest acyclic static path from src (src counted)."""
    memo, hop, on, work = {}, {}, set(), [(src, False)]
    while work:
        fn, done = work.pop()
        if done:
            on.discard(fn)
            best, nxt = 0, None
            for c in sorted(calls.get(fn, ())):
                d = memo.get(c)
                if d is not None and d > best:
                    best, nxt = d, c
            memo[fn], hop[fn] = frames.get(fn, 0) + best, nxt
            continue
        if fn in memo or fn in on:
            continue
        on.add(fn)
        work.append((fn, True))
        for c in sorted(calls.get(fn, ()), reverse=True):
            if c not in memo and c not in on:
                work.append((c, False))
    path, fn = [], src
    while fn is not None:
        path.append(fn)
        fn = hop.get(fn)
    return memo[src], path


def measure(frames, calls, chain):
    """-> (bytes, rows, errors) for one chain; rows are (bytes, cumulative, symbol)."""
    by_ident = {}
    for raw in frames:
        by_ident.setdefault(rsi.identity(raw), []).append(raw)
    errors, rows, total, prev = [], [], 0, None
    for connector, ident in chain:
        if connector == "->" and ident == "*":
            _, path = deepest(frames, calls, prev)
            for f in path[1:]:
                total += frames.get(f, 0)
                rows.append((frames.get(f, 0), total, f))
            prev = None
            continue
        if prev is None and connector is not None:
            errors.append(f"anchor after `-> *`: {ident}")
            return None, rows, errors
        syms = by_ident.get(ident, [])
        if len(syms) != 1:
            errors.append(f"anchor {'missing' if not syms else 'ambiguous'}: {ident}")
            return None, rows, errors
        sym = syms[0]
        if connector == "->":
            d, path = longest(frames, calls, prev, sym)
            if d is None:
                errors.append(f"no direct path: {rsi.identity(prev)} -> {ident}")
                return None, rows, errors
            seg = path[1:]
        elif connector == ">>" and sym not in calls.get(prev, ()):
            errors.append(f"no direct edge: {rsi.identity(prev)} >> {ident}")
            return None, rows, errors
        else:
            seg = [sym]
        for f in seg:
            total += frames.get(f, 0)
            rows.append((frames.get(f, 0), total, f))
        prev = sym
    return total, rows, errors


def self_test():
    frames = {"a": 100, "b": 50, "c": 70, "d": 10, "e": 1000}
    calls = {"a": {"b", "c"}, "b": {"d"}, "c": {"d", "a"}, "d": set(), "e": set()}
    d, path = longest(frames, calls, "a", "d")
    assert (d, path) == (180, ["a", "c", "d"]), (d, path)   # longest, back edge c->a cut
    assert longest(frames, calls, "d", "a") == (None, [])
    total, _, err = measure(frames, calls, [(None, "a"), ("->", "d"), ("=>", "e")])
    assert (total, err) == (1180, []), (total, err)
    _, _, err = measure(frames, calls, [(None, "d"), ("->", "a")])
    assert err and "no direct path" in err[0], err
    total, _, err = measure(frames, calls, [(None, "a"), (">>", "b"), (">>", "d")])
    assert (total, err) == (160, []), (total, err)
    _, _, err = measure(frames, calls, [(None, "a"), (">>", "d")])
    assert err and "no direct edge" in err[0], err
    total, _, err = measure(frames, calls, [(None, "b"), ("->", "*")])
    assert (total, err) == (60, []), (total, err)
    import tempfile
    with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as t:
        t.write("chain r 1\na\nrepeat 3\n-> d\n=> a\nendrepeat\nend\n")
    try:
        (_, _, chain), = read_chains(t.name)
    finally:
        os.unlink(t.name)
    assert chain == [(None, "a")] + [("->", "d"), ("=>", "a")] * 3, chain
    total, _, err = measure(frames, calls, chain)
    assert (total, err) == (100 + 3 * (70 + 10 + 100), []), (total, err)  # a, then (c, d, a) x3
    print("stack-chain-gate: self-test PASS")
    return 0


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("elf", nargs="?")
    ap.add_argument("--arch", choices=("x86_64", "aarch64"), default="x86_64")
    ap.add_argument("--chains", help="chain spec file (see module doc)")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()
    if args.self_test:
        return self_test()
    if not args.elf or not args.chains:
        ap.error("an ELF and --chains are required unless --self-test is given")
    text = sdg.disassemble(args.elf)
    if text is None:
        return 2
    frames, calls, _ = sdg.parse(text, args.arch, False)
    failed = False
    for name, budget, chain in read_chains(args.chains):
        total, rows, errors = measure(frames, calls, chain)
        if errors:
            failed = True
            print(f"stack-chain-gate: FAIL {name}: " + "; ".join(errors))
            continue
        verdict = "PASS" if total <= budget else "FAIL"
        failed |= total > budget
        print(f"stack-chain-gate: {verdict} {name}: {total} B (budget {budget} B)")
        if total > budget:
            for size, cum, sym in rows:
                print(f"    {size:6} {cum:6}  {rsi.identity(sym)}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
