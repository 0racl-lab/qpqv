#!/usr/bin/env python3
"""Mutation testing for QPQV.h.

Each mutation disables or weakens one safeguard in a copy of the contract,
rebuilds the test binary and runs all unit + fuzz tests. A mutation is
"caught" when at least one test fails. Every safeguard must be caught.

Usage: python3 mutate.py <path/to/QPQV.h> <dir with tests + harness>
Fuzz depth during mutation runs: QPQV_FUZZ_SEEDS / QPQV_FUZZ_STEPS (defaults 3 / 1500).
"""
import os, subprocess, sys, tempfile, shutil

MUTATIONS = [
    # (name, old text, new text)
    ("oldest commit wins: flipped", "locals.existing.commitTick <= locals.info.tick", "locals.existing.commitTick >= locals.info.tick"),
    ("oldest commit wins: removed", "if (locals.hasExisting && locals.existing.commitTick <= locals.info.tick)", "if (false)"),
    ("reveal: secret not checked", "else if (qpi.K12(input.secret) != locals.vault.lock)", "else if (false)"),
    ("reveal: commit not required", "if (!state.get().commits.get(locals.commitHash, locals.info))", "if (!state.get().commits.get(locals.commitHash, locals.info) && false)"),
    ("reveal: commit age not checked", "else if (qpi.tick() < locals.info.tick + QPQV_MIN_COMMIT_AGE_TICKS)", "else if (false)"),
    ("reveal: commit not consumed", "        state.mut().commits.removeByKey(locals.commitHash);\n        state.mut().commits.cleanupIfNeeded();\n        state.mut().totalCommitDeposits -= locals.info.deposit;", "        state.mut().totalCommitDeposits -= locals.info.deposit;"),
    ("reveal: close-to-nobody allowed", "if (input.nextLock == NULL_ID && input.destination == NULL_ID)", "if (false)"),
    ("reveal: window re-anchored on takeover", "locals.claim.windowStartTick = locals.existing.windowStartTick;", "locals.claim.windowStartTick = qpi.tick();"),
    ("reveal: fee not booked", "        state.mut().feePool += QPQV_REVEAL_FEE;\n        state.mut().totalFeesEarned += QPQV_REVEAL_FEE;\n\n        // Every", "\n        // Every"),
    ("finalize: window not enforced", "else if (qpi.tick() < locals.claim.windowStartTick + locals.vault.delayTicks)", "else if (false)"),
    ("finalize: payout not capped at balance", "            if (output.paid > locals.vault.balance)\n            {\n                output.paid = locals.vault.balance;\n            }\n            output.closed = false;\n        }\n\n        if (output.paid > 0)", "            output.closed = false;\n        }\n\n        if (output.paid > 0)"),
    ("finalize: lock not rotated", "            locals.vault.lock = locals.claim.nextLock;\n", "\n"),
    ("finalize: claim not removed", "        state.mut().claims.removeByKey(input.vaultId);\n        state.mut().claims.cleanupIfNeeded();\n\n        if (output.closed)", "\n        if (output.closed)"),
    ("finalize: totalLocked not reduced", "        state.mut().totalLocked -= output.paid;\n        state.mut().claims.removeByKey", "        state.mut().claims.removeByKey"),
    ("finalize: delay not clamped", "                if (locals.claim.newDelayTicks < QPQV_MIN_DELAY_TICKS)\n                {\n                    locals.vault.delayTicks = QPQV_MIN_DELAY_TICKS;\n                }\n                else if (locals.claim.newDelayTicks > QPQV_MAX_DELAY_TICKS)\n                {\n                    locals.vault.delayTicks = QPQV_MAX_DELAY_TICKS;\n                }\n                else", ""),
    ("finalize: half-set guardian pair accepted", "                && (locals.claim.nextCancelLock == NULL_ID) == (locals.claim.nextBackupLock == NULL_ID))", ")"),
    ("finalize: guardian change ignored", "if (locals.claim.guardianAction == 1\n", "if (locals.claim.guardianAction == 7\n"),
    ("cancel: secret not checked", "        else if (qpi.K12(input.cancelSecret) != locals.vault.cancelLock)", "        else if (false)"),
    ("cancel: works without guardian", "        else if (locals.vault.cancelLock == NULL_ID)\n        {\n            output.returnCode = QPQV_ERR_NO_GUARDIAN;\n        }\n", ""),
    ("cancel: claim kept", "output.claimRemoved = (state.mut().claims.removeByKey(input.vaultId) != NULL_INDEX);", "output.claimRemoved = false;"),
    ("cancel: lock not moved to backup", "locals.vault.lock = locals.vault.backupLock;", "locals.vault.lock = locals.vault.lock;"),
    ("cancel: guardian not disarmed", "        locals.vault.cancelLock = NULL_ID;\n        locals.vault.backupLock = NULL_ID;\n        locals.vault.cancelCount += 1;", "        locals.vault.cancelCount += 1;"),
    ("create: existing vault overwritten", "        else if (state.get().vaults.contains(input.vaultId))\n        {\n            output.returnCode = QPQV_ERR_VAULT_EXISTS;\n        }\n", ""),
    ("create: half-set guardian accepted", "\n            || (input.cancelLock == NULL_ID) != (input.backupLock == NULL_ID))", ")"),
    ("create: min delay not enforced", "|| input.delayTicks < QPQV_MIN_DELAY_TICKS ||", "||"),
    ("commit: deposit not escalated", "locals.deposit = QPQV_COMMIT_DEPOSIT_BASE << locals.step;", "locals.deposit = QPQV_COMMIT_DEPOSIT_BASE;"),
    ("commit: deposit not charged", "if (qpi.invocationReward() < (sint64)(QPQV_COMMIT_FEE + locals.deposit))", "if (qpi.invocationReward() < (sint64)(QPQV_COMMIT_FEE))"),
    ("commit: duplicate hash overwrites", "        else if (state.get().commits.contains(input.commitHash))\n        {\n            output.returnCode = QPQV_ERR_COMMIT_EXISTS;\n        }\n", ""),
    ("reveal: deposit not refunded", "qpi.transfer(locals.info.committer, (sint64)locals.info.deposit);", "locals.info.deposit = locals.info.deposit;"),
    ("reveal: deposit refunded to caller", "qpi.transfer(locals.info.committer, (sint64)locals.info.deposit);", "qpi.transfer(qpi.invocator(), (sint64)locals.info.deposit);"),
    ("end epoch: expired deposit not forfeited", "                state.mut().feePool += locals.info.deposit;\n", ""),
    ("end epoch: expired commits not pruned", "                state.mut().commits.removeByIndex(locals.index);\n", ""),
    ("deposit: fee not booked", "        state.mut().feePool += QPQV_DEPOSIT_FEE;\n", ""),
]


def run(cmd, cwd, env=None):
    return subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True)


def main():
    src, testdir = sys.argv[1], sys.argv[2]
    original = open(src).read()
    env = dict(os.environ)
    env.setdefault("QPQV_FUZZ_SEEDS", "3")
    env.setdefault("QPQV_FUZZ_STEPS", "1500")
    caught, missed, invalid = [], [], []
    with tempfile.TemporaryDirectory() as tmp:
        os.makedirs(os.path.join(tmp, "contracts"))
        for f in os.listdir(testdir):
            if f.endswith((".h", ".cpp")):
                shutil.copy(os.path.join(testdir, f), tmp)
        for name, old, new in MUTATIONS:
            if old not in original:
                invalid.append((name, "pattern not found"))
                print(f"  INVALID  {name}: pattern not found")
                continue
            open(os.path.join(tmp, "contracts", "QPQV.h"), "w").write(original.replace(old, new, 1))
            b = run(["g++", "-std=c++20", "-O2", "-w", "-I.", "all_tests.cpp", "-o", "mt"], tmp)
            if b.returncode != 0:
                invalid.append((name, "does not compile"))
                print(f"  INVALID  {name}: does not compile")
                continue
            r = run(["./mt"], tmp, env)
            if r.returncode != 0:
                caught.append(name)
                fails = sorted({l.split("]")[1].strip() for l in r.stdout.splitlines() if l.startswith("[ FAIL ]")})
                print(f"  caught   {name}  <- {', '.join(fails)}")
            else:
                missed.append(name)
                print(f"  MISSED   {name}")
    print(f"\n{len(caught)}/{len(MUTATIONS)} mutations caught, {len(missed)} missed, {len(invalid)} invalid")
    sys.exit(0 if not missed and not invalid else 1)


if __name__ == "__main__":
    main()
