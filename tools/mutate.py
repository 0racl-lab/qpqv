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
    ("oldest commit wins: flipped", "locals.vault.hasClaim && locals.vault.claim.commitTick <= locals.info.tick", "locals.vault.hasClaim && locals.vault.claim.commitTick >= locals.info.tick"),
    ("oldest commit wins: removed", "else if (locals.vault.hasClaim && locals.vault.claim.commitTick <= locals.info.tick)", "else if (false)"),
    ("first seen: rule not enforced", "            if (locals.info.tick >= locals.vault.secretSeenTick)", "            if (false)"),
    ("first seen: not saved when the reveal fails", "            locals.vault.secretSeenTick = qpi.tick();\n            state.mut().vaults.set(input.vaultId, locals.vault);\n", "            locals.vault.secretSeenTick = qpi.tick();\n"),
    ("first seen: not reset after finalize", "            locals.vault.secretSeenTick = 0;\n            locals.vault.hasClaim = false;", "            locals.vault.hasClaim = false;"),
    ("first seen: not reset after cancel", "        locals.vault.secretSeenTick = 0;\n        locals.vault.cancelLock = NULL_ID;", "        locals.vault.cancelLock = NULL_ID;"),
    ("min delay below the pending-tx horizon", "constexpr uint32 QPQV_MIN_DELAY_TICKS = 3000;", "constexpr uint32 QPQV_MIN_DELAY_TICKS = 20;"),
    ("reveal: secret not checked", "else if (qpi.K12(input.secret) != locals.vault.lock)", "else if (false)"),
    ("reveal: commit not required", "        else\n        {\n            output.returnCode = QPQV_ERR_COMMIT_NOT_FOUND;\n        }\n", "        else\n        {\n        }\n"),
    ("reveal: commit age not checked", "else if (qpi.tick() < locals.info.tick + QPQV_MIN_COMMIT_AGE_TICKS)", "else if (false)"),
    ("reveal: commit not consumed", "        if (!locals.fromPin)\n        {\n            state.mut().commits.removeByKey(locals.commitHash);\n            state.mut().commits.cleanupIfNeeded();\n        }\n", ""),
    ("reveal: close-to-nobody allowed", "else if (input.nextLock == NULL_ID && (input.destination == NULL_ID || input.destination == SELF))", "else if (false)"),
    ("reveal: close-to-contract allowed", "(input.destination == NULL_ID || input.destination == SELF))", "(input.destination == NULL_ID))"),
    ("reveal: window re-anchored on takeover", "locals.claim.windowStartTick = locals.vault.claim.windowStartTick;", "locals.claim.windowStartTick = qpi.tick();"),
    ("reveal: fee not booked", "        state.mut().feePool += QPQV_REVEAL_FEE;\n        state.mut().totalFeesEarned += QPQV_REVEAL_FEE;\n", ""),
    ("reveal: open-claim count not raised", "            state.mut().openClaims += 1;\n", ""),
    ("finalize: window not enforced", "else if (qpi.tick() < locals.vault.claim.windowStartTick + locals.vault.delayTicks)", "else if (false)"),
    ("finalize: payout to the contract itself", "else if (locals.claim.destination == NULL_ID || locals.claim.destination == SELF)", "else if (locals.claim.destination == NULL_ID)"),
    ("finalize: payout not capped at balance", "            if (output.paid > locals.vault.balance)\n            {\n                output.paid = locals.vault.balance;\n            }\n            output.closed = false;\n        }\n\n        if (output.paid > 0)", "            output.closed = false;\n        }\n\n        if (output.paid > 0)"),
    ("finalize: lock not rotated", "            locals.vault.lock = locals.claim.nextLock;\n", "\n"),
    ("finalize: claim not cleared", "            locals.vault.secretSeenTick = 0;\n            locals.vault.hasClaim = false;", "            locals.vault.secretSeenTick = 0;"),
    ("finalize: totalLocked not reduced", "        state.mut().totalLocked -= output.paid;\n", ""),
    ("finalize: open-claim count not lowered", "        state.mut().totalLocked -= output.paid;\n        state.mut().openClaims -= 1;", "        state.mut().totalLocked -= output.paid;"),
    ("finalize: delay not clamped", "                if (locals.claim.newDelayTicks < QPQV_MIN_DELAY_TICKS)\n                {\n                    locals.vault.delayTicks = QPQV_MIN_DELAY_TICKS;\n                }\n                else if (locals.claim.newDelayTicks > QPQV_MAX_DELAY_TICKS)\n                {\n                    locals.vault.delayTicks = QPQV_MAX_DELAY_TICKS;\n                }\n                else", ""),
    ("finalize: half-set guardian pair accepted", "                && (locals.claim.nextCancelLock == NULL_ID) == (locals.claim.nextBackupLock == NULL_ID))", ")"),
    ("finalize: guardian change ignored", "if (locals.claim.guardianAction == 1\n", "if (locals.claim.guardianAction == 7\n"),
    ("cancel: secret not checked", "        else if (qpi.K12(input.cancelSecret) != locals.vault.cancelLock)", "        else if (false)"),
    ("cancel: works without guardian", "        else if (locals.vault.cancelLock == NULL_ID)\n        {\n            output.returnCode = QPQV_ERR_NO_GUARDIAN;\n        }\n", ""),
    ("cancel: claim kept", "            state.mut().openClaims -= 1;\n        }\n        locals.vault.hasClaim = false;\n", "            state.mut().openClaims -= 1;\n        }\n"),
    ("cancel: lock not moved to backup", "locals.vault.lock = locals.vault.backupLock;", "locals.vault.lock = locals.vault.lock;"),
    ("cancel: guardian not disarmed", "        locals.vault.cancelLock = NULL_ID;\n        locals.vault.backupLock = NULL_ID;\n        locals.vault.cancelCount += 1;", "        locals.vault.cancelCount += 1;"),
    ("create: existing vault overwritten", "        else if (state.get().vaults.contains(input.vaultId))\n        {\n            output.returnCode = QPQV_ERR_VAULT_EXISTS;\n        }\n", ""),
    ("create: half-set guardian accepted", "\n            || (input.cancelLock == NULL_ID) != (input.backupLock == NULL_ID))", ")"),
    ("create: min delay not enforced", "|| input.delayTicks < QPQV_MIN_DELAY_TICKS ||", "||"),
    ("commit: deposit not escalated", "locals.deposit = QPQV_COMMIT_DEPOSIT_BASE << locals.step;", "locals.deposit = QPQV_COMMIT_DEPOSIT_BASE;"),
    ("commit: deposit not charged", "if (qpi.invocationReward() < (sint64)(QPQV_COMMIT_FEE + locals.deposit))", "if (qpi.invocationReward() < (sint64)(QPQV_COMMIT_FEE))"),
    ("commit: duplicate hash overwrites", "        else if (state.get().commits.contains(input.commitHash))\n        {\n            output.returnCode = QPQV_ERR_COMMIT_EXISTS;\n        }\n", ""),
    ("reveal: deposit not refunded", "if (qpi.transfer(locals.info.committer, (sint64)locals.info.deposit) < 0)", "if (false)"),
    ("reveal: deposit refunded to caller", "if (qpi.transfer(locals.info.committer, (sint64)locals.info.deposit) < 0)", "if (qpi.transfer(qpi.invocator(), (sint64)locals.info.deposit) < 0)"),
    ("end epoch: expired deposit not forfeited", "                state.mut().feePool += locals.info.deposit;\n", ""),
    ("end epoch: expired commits not pruned", "                state.mut().commits.removeByIndex(locals.index);\n", ""),
    ("deposit: fee not booked", "        state.mut().feePool += QPQV_DEPOSIT_FEE;\n", ""),
    ("callback: procedure rewards booked again", "        if (input.type == TransferType::procedureTransaction\n            || input.type == TransferType::procedureInvocationByOtherContract)\n        {\n            return;\n        }\n", ""),
    ("callback: mistaken plain transfer not returned", "        if (input.type == TransferType::standardTransaction\n            && qpi.transfer(input.sourceId, input.amount) >= 0)", "        if (false)"),
    ("callback: unsolicited QU not booked", "        state.mut().feePool += input.amount;\n        state.mut().totalUnsolicitedIncome += input.amount;\n", "        state.mut().totalUnsolicitedIncome += input.amount;\n"),
    ("finalize: transfer result ignored", "            if (locals.transferResult < 0)\n", "            if (false)\n"),
    ("pin: too-early commit not pinned", "                if (!locals.fromPin && (!locals.vault.hasPin || locals.info.tick < locals.vault.pinnedCommit.tick))", "                if (false)"),
    ("pin: left in the shared table too", "                    state.mut().commits.removeByKey(locals.commitHash);   // deposit now held by the pin\n", ""),
    ("pin: younger commit takes the slot", "(!locals.vault.hasPin || locals.info.tick < locals.vault.pinnedCommit.tick)", "(!locals.vault.hasPin || locals.info.tick > locals.vault.pinnedCommit.tick)"),
    ("pin: displaced pin deposit not returned", "                        locals.released = locals.vault.pinnedCommit;\n                        state.mut().totalCommitDeposits -= locals.released.deposit;", "                        locals.released = locals.vault.pinnedCommit;"),
    ("pin: not looked up on reveal", "        else if (locals.vault.hasPin && locals.vault.pinnedCommitHash == locals.commitHash)", "        else if (false)"),
    ("pin: not cleared when used", "        if (locals.fromPin)\n        {\n            locals.vault.hasPin = false;\n        }\n", ""),
    ("pin: not released on finalize", "        // The lock changes (or the vault closes): a pin for the old lock is useless, release it.\n        if (locals.vault.hasPin)", "        if (false)"),
    ("pin: not released on cancel", "        locals.vault.hasClaim = false;\n        if (locals.vault.hasPin)", "        locals.vault.hasClaim = false;\n        if (false)"),
    ("reveal: refused deposit refund not booked", "                state.mut().feePool += locals.info.deposit;\n                state.mut().totalForfeited += locals.info.deposit;\n            }\n        }\n\n        output.finalizeTick", "            }\n        }\n\n        output.finalizeTick"),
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
