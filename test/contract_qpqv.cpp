#define NO_UEFI

#include "qpqv_test_helpers.h"

// ---------------------------------------------------------------- core flow

TEST(ContractQPQV, CommitHashMatchesOffChainK12)
{
    ContractTestingQpqv t; Fixture f;
    auto p = withGuardian(pre(f.vaultId, f.s0, OWNER_DEST, f.l1, 123456), lockOf(f.cancel1), lockOf(f.backup1));
    auto o = t.compute(p);
    EXPECT_EQ(o.commitHash, k12(&p, sizeof(p)));
    EXPECT_EQ(o.lockOfSecret, f.l0);
}

TEST(ContractQPQV, HappyPathWithdrawAndRotate)
{
    ContractTestingQpqv t; Fixture f;
    t.fund(OWNER, 10000000000LL);
    t.fund(RELAYER, 10000000LL);
    t.fund(ATTACKER, 1000LL);   // core ignores calls from identities that are not in the spectrum
    EXPECT_EQ(t.create(OWNER, f.vaultId, f.l0, D0 + 50, QPQV_CREATE_FEE + 5000000000ULL), QPQV_SUCCESS);
    t.checkInvariant();

    auto p = pre(f.vaultId, f.s0, OWNER_DEST, f.l1, 2000000000ULL);
    id h = k12(&p, sizeof(p));
    EXPECT_EQ(t.commit(RELAYER, h), QPQV_SUCCESS);   // any identity may submit
    EXPECT_TRUE(t.getCommit(h).exists);
    EXPECT_EQ(getBalance(RELAYER), 10000000LL - COMMIT_COST);
    t.checkInvariant();

    t.ticks(1);
    EXPECT_EQ(t.reveal(RELAYER, p), QPQV_ERR_COMMIT_TOO_YOUNG);
    t.ticks(2);
    EXPECT_EQ(t.reveal(RELAYER, p), QPQV_SUCCESS);
    EXPECT_FALSE(t.getCommit(h).exists);
    // deposit refunded, only fees spent
    EXPECT_EQ(getBalance(RELAYER), 10000000LL - (sint64)QPQV_COMMIT_FEE - 2 * (sint64)QPQV_REVEAL_FEE);
    t.checkInvariant();

    auto v = t.getVault(f.vaultId);
    EXPECT_TRUE(v.hasClaim);
    EXPECT_EQ(t.finalize(RELAYER, f.vaultId).returnCode, QPQV_ERR_WINDOW_OPEN);

    t.ticks(D0 + 50);
    auto fo = t.finalize(ATTACKER, f.vaultId);       // anyone may finalize, money still goes to OWNER_DEST
    EXPECT_EQ(fo.returnCode, QPQV_SUCCESS);
    EXPECT_EQ(fo.paid, 2000000000ULL);
    EXPECT_EQ(getBalance(OWNER_DEST), 2000000000LL);
    EXPECT_EQ(getBalance(ATTACKER), 1000);           // the caller gains nothing

    v = t.getVault(f.vaultId);
    EXPECT_EQ(v.vault.lock, f.l1);
    EXPECT_EQ(v.vault.balance, 3000000000ULL);
    EXPECT_EQ(v.vault.sequence, 1ULL);
    EXPECT_FALSE(v.hasClaim);
    t.checkInvariant();

    // Old secret is now useless.
    auto replay = pre(f.vaultId, f.s0, ATTACKER_DEST, f.l2, 1);
    t.fund(ATTACKER, 10000000);
    EXPECT_EQ(t.commitAndReveal(ATTACKER, replay), QPQV_ERR_WRONG_SECRET);
}

TEST(ContractQPQV, AttackerWhoLearnsSecretFromRevealCannotWin)
{
    ContractTestingQpqv t; Fixture f;
    t.fund(OWNER, 10000000000LL);
    t.fund(ATTACKER, 10000000LL);
    t.create(OWNER, f.vaultId, f.l0, D0 + 50, QPQV_CREATE_FEE + 1000000000ULL);

    auto owner = pre(f.vaultId, f.s0, OWNER_DEST, f.l1, 1000000000ULL);
    EXPECT_EQ(t.commitAndReveal(OWNER, owner), QPQV_SUCCESS);

    // Attacker now knows s0 and builds its own claim with a younger commit.
    // Its commit is after the secret first reached the chain: first-seen rule rejects it.
    auto evil = pre(f.vaultId, f.s0, ATTACKER_DEST, id(66, 66, 66, 66), 1000000000ULL);
    EXPECT_EQ(t.commitAndReveal(ATTACKER, evil), QPQV_ERR_COMMIT_AFTER_SEEN);

    t.ticks(D0 + 50);
    EXPECT_EQ(t.finalize(OWNER, f.vaultId).returnCode, QPQV_SUCCESS);
    EXPECT_EQ(getBalance(OWNER_DEST), 1000000000LL);
    EXPECT_EQ(getBalance(ATTACKER_DEST), 0);
    t.checkInvariant();
}

TEST(ContractQPQV, OwnerOlderCommitDisplacesAttackerClaim)
{
    // Owner reveal tx was seen by the attacker but dropped before inclusion.
    ContractTestingQpqv t; Fixture f;
    t.fund(OWNER, 10000000000LL);
    t.fund(ATTACKER, 10000000LL);
    t.create(OWNER, f.vaultId, f.l0, D0 + 50, QPQV_CREATE_FEE + 1000000000ULL);

    auto owner = pre(f.vaultId, f.s0, OWNER_DEST, f.l1, 1000000000ULL);
    t.commit(OWNER, k12(&owner, sizeof(owner)));
    t.ticks(3);

    auto evil = pre(f.vaultId, f.s0, ATTACKER_DEST, id(66, 66, 66, 66), 1000000000ULL);
    EXPECT_EQ(t.commitAndReveal(ATTACKER, evil), QPQV_SUCCESS);  // attacker gets a claim first
    t.ticks(10);
    EXPECT_EQ(t.reveal(OWNER, owner), QPQV_SUCCESS);              // older commit takes it over

    auto v = t.getVault(f.vaultId);
    EXPECT_EQ(v.claim.destination, OWNER_DEST);
    t.ticks(D0 + 40);                                                  // window anchored to first reveal
    EXPECT_EQ(t.finalize(OWNER, f.vaultId).returnCode, QPQV_SUCCESS);
    EXPECT_EQ(getBalance(OWNER_DEST), 1000000000LL);
    EXPECT_EQ(getBalance(ATTACKER_DEST), 0);
    EXPECT_EQ(t.getVault(f.vaultId).vault.lock, f.l1);
    t.checkInvariant();
}

TEST(ContractQPQV, RejectionsAndRefunds)
{
    ContractTestingQpqv t; Fixture f;
    t.fund(OWNER, 10000000000LL);
    EXPECT_EQ(t.create(OWNER, f.vaultId, f.l0, D0, 10), QPQV_ERR_INSUFFICIENT_FEE);
    EXPECT_EQ(t.create(OWNER, f.vaultId, f.l0, D0 - 1, QPQV_CREATE_FEE), QPQV_ERR_INVALID_PARAMS);   // just under the minimum
    EXPECT_EQ(t.create(OWNER, NULL_ID, f.l0, D0, QPQV_CREATE_FEE), QPQV_ERR_INVALID_PARAMS);
    EXPECT_EQ(t.create(OWNER, f.vaultId, f.l0, D0, QPQV_CREATE_FEE, lockOf(f.cancel0), NULL_ID), QPQV_ERR_INVALID_PARAMS);
    EXPECT_EQ(getBalance(OWNER), 10000000000LL);       // all refunded
    EXPECT_EQ(t.create(OWNER, f.vaultId, f.l0, D0 + 50, QPQV_CREATE_FEE + 100), QPQV_SUCCESS);
    EXPECT_EQ(t.create(OWNER, f.vaultId, f.l0, D0 + 50, QPQV_CREATE_FEE + 100), QPQV_ERR_VAULT_EXISTS);
    EXPECT_EQ(t.deposit(OWNER, id(123, 0, 0, 0), 5000), QPQV_ERR_VAULT_NOT_FOUND);
    EXPECT_EQ(t.deposit(OWNER, f.vaultId, 50000), QPQV_SUCCESS);
    EXPECT_EQ(t.getVault(f.vaultId).vault.balance, 100ULL + 50000 - QPQV_DEPOSIT_FEE);

    auto p = pre(f.vaultId, f.s0, OWNER_DEST, f.l1, 1);
    EXPECT_EQ(t.reveal(OWNER, p), QPQV_ERR_COMMIT_NOT_FOUND);
    id h = k12(&p, sizeof(p));
    EXPECT_EQ(t.commit(OWNER, h, QPQV_COMMIT_FEE), QPQV_ERR_INSUFFICIENT_FEE);   // fee without deposit
    EXPECT_EQ(t.commit(OWNER, h, COMMIT_COST + 777), QPQV_SUCCESS);             // excess refunded
    EXPECT_EQ(t.commit(OWNER, h), QPQV_ERR_COMMIT_EXISTS);
    EXPECT_EQ(t.finalize(OWNER, f.vaultId).returnCode, QPQV_ERR_NO_CLAIM);
    EXPECT_EQ(t.cancel(OWNER, f.vaultId, f.cancel0).returnCode, QPQV_ERR_NO_GUARDIAN);
    t.checkInvariant();
}

TEST(ContractQPQV, CloseVaultPaysEverything)
{
    ContractTestingQpqv t; Fixture f;
    t.fund(OWNER, 10000000000LL);
    t.create(OWNER, f.vaultId, f.l0, D0 + 20, QPQV_CREATE_FEE + 700);
    t.deposit(OWNER, f.vaultId, QPQV_DEPOSIT_FEE + 300);
    auto p = pre(f.vaultId, f.s0, OWNER_DEST, NULL_ID, 1);   // amount ignored on close
    EXPECT_EQ(t.commitAndReveal(OWNER, p), QPQV_SUCCESS);
    t.ticks(D0 + 20);
    auto o = t.finalize(OWNER, f.vaultId);
    EXPECT_TRUE(o.closed);
    EXPECT_EQ(o.paid, 1000ULL);
    EXPECT_FALSE(t.getVault(f.vaultId).exists);
    t.checkInvariant();
}

TEST(ContractQPQV, CloseToNullDestinationRejected)
{
    ContractTestingQpqv t; Fixture f;
    t.fund(OWNER, 10000000000LL);
    t.create(OWNER, f.vaultId, f.l0, D0 + 20, QPQV_CREATE_FEE + 700);
    auto p = pre(f.vaultId, f.s0, NULL_ID, NULL_ID, 0);
    EXPECT_EQ(t.commitAndReveal(OWNER, p), QPQV_ERR_INVALID_PARAMS);
}

TEST(ContractQPQV, RotationOnlyChangesLockAndDelay)
{
    ContractTestingQpqv t; Fixture f;
    t.fund(OWNER, 10000000000LL);
    t.create(OWNER, f.vaultId, f.l0, D0 + 20, QPQV_CREATE_FEE + 5000);
    auto p = pre(f.vaultId, f.s0, NULL_ID, f.l1, 999, 5000000);   // delay above max gets clamped
    EXPECT_EQ(t.commitAndReveal(OWNER, p), QPQV_SUCCESS);
    t.ticks(D0 + 20);
    auto o = t.finalize(OWNER, f.vaultId);
    EXPECT_EQ(o.paid, 0ULL);
    auto v = t.getVault(f.vaultId);
    EXPECT_EQ(v.vault.balance, 5000ULL);
    EXPECT_EQ(v.vault.lock, f.l1);
    EXPECT_EQ(v.vault.delayTicks, QPQV_MAX_DELAY_TICKS);
    t.checkInvariant();
}

// ---------------------------------------------------------------- guardian

TEST(ContractQPQV, GuardianCancelsCoercedWithdrawalAndRestoresOwner)
{
    // Wrench attack (or stolen seed): the owner secret is forced out and a
    // withdrawal to the attacker is opened. The guardian vetoes it.
    ContractTestingQpqv t; Fixture f;
    t.fund(OWNER, 10000000000LL);
    t.fund(ATTACKER, 10000000LL);
    t.fund(GUARDIAN, 10000000LL);
    EXPECT_EQ(t.create(OWNER, f.vaultId, f.l0, D0 + 100, QPQV_CREATE_FEE + 1000000000ULL,
                       lockOf(f.cancel0), lockOf(f.backup0)), QPQV_SUCCESS);
    EXPECT_TRUE(t.getVault(f.vaultId).hasGuardian);

    auto coerced = pre(f.vaultId, f.s0, ATTACKER_DEST, id(66, 66, 66, 66), 1000000000ULL);
    EXPECT_EQ(t.commitAndReveal(ATTACKER, coerced), QPQV_SUCCESS);
    t.ticks(50);

    EXPECT_EQ(t.cancel(GUARDIAN, f.vaultId, f.backup0).returnCode, QPQV_ERR_WRONG_SECRET);
    auto c = t.cancel(GUARDIAN, f.vaultId, f.cancel0);
    EXPECT_EQ(c.returnCode, QPQV_SUCCESS);
    EXPECT_TRUE(c.claimRemoved);

    auto v = t.getVault(f.vaultId);
    EXPECT_FALSE(v.hasClaim);
    EXPECT_FALSE(v.hasGuardian);
    EXPECT_EQ(v.vault.lock, lockOf(f.backup0));
    EXPECT_EQ(v.vault.cancelCount, 1ULL);

    t.ticks(D0 + 100);
    EXPECT_EQ(t.finalize(ATTACKER, f.vaultId).returnCode, QPQV_ERR_NO_CLAIM);
    EXPECT_EQ(getBalance(ATTACKER_DEST), 0);

    // The leaked owner secret no longer opens anything.
    auto retry = pre(f.vaultId, f.s0, ATTACKER_DEST, id(67, 67, 67, 67), 1000000000ULL);
    EXPECT_EQ(t.commitAndReveal(ATTACKER, retry), QPQV_ERR_WRONG_SECRET);

    // Copying the published Cancel does nothing more (guardian is disarmed).
    EXPECT_EQ(t.cancel(ATTACKER, f.vaultId, f.cancel0).returnCode, QPQV_ERR_NO_GUARDIAN);

    // Guardian hands the vault back to a fresh owner lock and re-arms itself.
    auto restore = withGuardian(pre(f.vaultId, f.backup0, NULL_ID, f.l1, 0), lockOf(f.cancel1), lockOf(f.backup1));
    EXPECT_EQ(t.commitAndReveal(GUARDIAN, restore), QPQV_SUCCESS);
    t.ticks(D0 + 100);
    EXPECT_EQ(t.finalize(GUARDIAN, f.vaultId).returnCode, QPQV_SUCCESS);
    v = t.getVault(f.vaultId);
    EXPECT_EQ(v.vault.lock, f.l1);
    EXPECT_EQ(v.vault.cancelLock, lockOf(f.cancel1));
    EXPECT_EQ(v.vault.backupLock, lockOf(f.backup1));
    EXPECT_EQ(v.vault.balance, 1000000000ULL);
    t.checkInvariant();
}

TEST(ContractQPQV, GuardianCanVetoAttemptToRemoveGuardian)
{
    ContractTestingQpqv t; Fixture f;
    t.fund(OWNER, 10000000000LL);
    t.fund(ATTACKER, 10000000LL);
    t.fund(GUARDIAN, 10000000LL);
    t.create(OWNER, f.vaultId, f.l0, D0 + 100, QPQV_CREATE_FEE + 1000, lockOf(f.cancel0), lockOf(f.backup0));

    // Coercer tries to strip the guardian first, planning to withdraw later.
    auto strip = withGuardian(pre(f.vaultId, f.s0, NULL_ID, id(66, 66, 66, 66), 0), NULL_ID, NULL_ID);
    EXPECT_EQ(t.commitAndReveal(ATTACKER, strip), QPQV_SUCCESS);
    EXPECT_TRUE(t.getVault(f.vaultId).hasGuardian);        // not applied before Finalize
    EXPECT_EQ(t.cancel(GUARDIAN, f.vaultId, f.cancel0).returnCode, QPQV_SUCCESS);
    t.ticks(D0 + 100);
    EXPECT_EQ(t.finalize(ATTACKER, f.vaultId).returnCode, QPQV_ERR_NO_CLAIM);
    EXPECT_EQ(t.getVault(f.vaultId).vault.lock, lockOf(f.backup0));
    t.checkInvariant();
}

TEST(ContractQPQV, OwnerCanReplaceGuardianWhenUncontested)
{
    ContractTestingQpqv t; Fixture f;
    t.fund(OWNER, 10000000000LL);
    t.create(OWNER, f.vaultId, f.l0, D0 + 30, QPQV_CREATE_FEE + 1000, lockOf(f.cancel0), lockOf(f.backup0));
    auto p = withGuardian(pre(f.vaultId, f.s0, NULL_ID, f.l1, 0), lockOf(f.cancel1), lockOf(f.backup1));
    EXPECT_EQ(t.commitAndReveal(OWNER, p), QPQV_SUCCESS);
    t.ticks(D0 + 30);
    EXPECT_EQ(t.finalize(OWNER, f.vaultId).returnCode, QPQV_SUCCESS);
    auto v = t.getVault(f.vaultId);
    EXPECT_EQ(v.vault.cancelLock, lockOf(f.cancel1));
    EXPECT_EQ(v.vault.backupLock, lockOf(f.backup1));

    // Half-set guardian pair is ignored, guardian stays as it was.
    auto half = withGuardian(pre(f.vaultId, f.s1, NULL_ID, f.l2, 0), lockOf(f.cancel0), NULL_ID);
    EXPECT_EQ(t.commitAndReveal(OWNER, half), QPQV_SUCCESS);
    t.ticks(D0 + 30);
    EXPECT_EQ(t.finalize(OWNER, f.vaultId).returnCode, QPQV_SUCCESS);
    v = t.getVault(f.vaultId);
    EXPECT_EQ(v.vault.lock, f.l2);
    EXPECT_EQ(v.vault.cancelLock, lockOf(f.cancel1));
    t.checkInvariant();
}

TEST(ContractQPQV, PanicCancelWithoutOpenClaim)
{
    // Owner suspects the seed is stolen: guardian moves funds to backup pre-emptively.
    ContractTestingQpqv t; Fixture f;
    t.fund(OWNER, 10000000000LL);
    t.fund(GUARDIAN, 10000000LL);
    t.create(OWNER, f.vaultId, f.l0, D0 + 30, QPQV_CREATE_FEE + 1000, lockOf(f.cancel0), lockOf(f.backup0));
    auto c = t.cancel(GUARDIAN, f.vaultId, f.cancel0, QPQV_CANCEL_FEE + 5);
    EXPECT_EQ(c.returnCode, QPQV_SUCCESS);
    EXPECT_FALSE(c.claimRemoved);
    EXPECT_EQ(getBalance(GUARDIAN), 10000000LL - (sint64)QPQV_CANCEL_FEE);
    EXPECT_EQ(t.getVault(f.vaultId).vault.lock, lockOf(f.backup0));
    t.checkInvariant();
}

// ---------------------------------------------------------------- anti-spam

TEST(ContractQPQV, CommitDepositEscalatesAndForfeitsOnExpiry)
{
    ContractTestingQpqv t;
    t.fund(ATTACKER, 100000000000000LL);   // 10^14 <= MAX_SUPPLY (see test helper rules)
    EXPECT_EQ(t.getInfo().currentCommitDeposit, QPQV_COMMIT_DEPOSIT_BASE);

    const uint64 eighth = QPQV_MAX_COMMITS / 8;
    for (uint64 i = 0; i < eighth; i++)
    {
        t.commit(ATTACKER, id(1000 + i, 7, 7, 7), QPQV_COMMIT_FEE + QPQV_COMMIT_DEPOSIT_BASE);
    }
    EXPECT_EQ(t.getInfo().numberOfCommits, eighth);
    EXPECT_EQ(t.getInfo().currentCommitDeposit, QPQV_COMMIT_DEPOSIT_BASE * 2);
    EXPECT_EQ(t.commit(ATTACKER, id(1, 2, 3, 4), QPQV_COMMIT_FEE + QPQV_COMMIT_DEPOSIT_BASE), QPQV_ERR_INSUFFICIENT_FEE);
    EXPECT_EQ(t.commit(ATTACKER, id(1, 2, 3, 4), QPQV_COMMIT_FEE + 2 * QPQV_COMMIT_DEPOSIT_BASE), QPQV_SUCCESS);
    t.checkInvariant();

    uint64 locked = t.state()->totalCommitDeposits;
    EXPECT_EQ(locked, eighth * QPQV_COMMIT_DEPOSIT_BASE + 2 * QPQV_COMMIT_DEPOSIT_BASE);

    // Spam is pruned after expiry and the deposits are forfeited.
    t.ticks(QPQV_COMMIT_EXPIRY_TICKS + 1);
    t.endEpoch();
    EXPECT_EQ(t.getInfo().numberOfCommits, 0ULL);
    EXPECT_EQ(t.state()->totalCommitDeposits, 0ULL);
    EXPECT_EQ(t.state()->totalForfeited, locked);
    EXPECT_EQ(t.getInfo().currentCommitDeposit, QPQV_COMMIT_DEPOSIT_BASE);
    t.checkInvariant();
}

TEST(ContractQPQV, EndEpochPrunesCommitsAndSplitsFees)
{
    ContractTestingQpqv t; Fixture f;
    t.fund(OWNER, 100000000000LL);
    t.create(OWNER, f.vaultId, f.l0, D0 + 20, QPQV_CREATE_FEE + 1000);
    id stale(42, 42, 42, 42), fresh(43, 43, 43, 43);
    t.commit(OWNER, stale);
    t.ticks(QPQV_COMMIT_EXPIRY_TICKS + 1);
    t.commit(OWNER, fresh);

    uint64 poolBefore = t.state()->feePool;
    EXPECT_EQ(poolBefore, QPQV_CREATE_FEE + 2 * QPQV_COMMIT_FEE);
    t.endEpoch();

    EXPECT_FALSE(t.getCommit(stale).exists);
    EXPECT_TRUE(t.getCommit(fresh).exists);

    uint64 pool = poolBefore + QPQV_COMMIT_DEPOSIT_BASE;   // stale deposit forfeited into the pool
    uint64 burned = pool * QPQV_BURN_PERCENT / 100;
    uint64 perShare = (pool - burned) / NUMBER_OF_COMPUTORS;
    EXPECT_EQ(t.state()->totalBurned, burned);
    EXPECT_EQ(t.state()->totalDividends, perShare * NUMBER_OF_COMPUTORS);
    EXPECT_EQ(t.state()->feePool, pool - burned - perShare * NUMBER_OF_COMPUTORS);
    t.checkInvariant();
}

// ---------------------------------------------------------------- quantum attacker

TEST(ContractQPQV, QuantumAttackerCanForgeAnyIdentityButNotOpenVault)
{
    // Q-day: the attacker can sign as ANY identity, including the owner, the relayer
    // and the guardian. It cannot invert K12.
    ContractTestingQpqv t; Fixture f;
    t.fund(OWNER, 10000000000LL);
    t.fund(RELAYER, 1000000000LL);
    t.fund(GUARDIAN, 1000LL);   // the guardian identity exists on chain, so forged calls from it execute
    t.create(OWNER, f.vaultId, f.l0, D0 + 50, QPQV_CREATE_FEE + 5000000000ULL, lockOf(f.cancel0), lockOf(f.backup0));
    sint64 ownerWallet = getBalance(OWNER);

    // 1. QU in a plain wallet is simply gone.
    forgeTransfer(OWNER, QUANTUM_LOOT, ownerWallet);
    EXPECT_EQ(getBalance(OWNER), 0);
    EXPECT_EQ(getBalance(QUANTUM_LOOT), ownerWallet);

    // 2. Acting AS the owner / guardian gets nothing without the K12 secrets.
    forgeTransfer(RELAYER, OWNER, 500000000);      // attacker funds the forged owner calls with stolen QU
    for (uint64 i = 0; i < 50; i++)
    {
        id guess(i, 0xABCDEF, 3, 3);
        auto p = pre(f.vaultId, guess, ATTACKER_DEST, NULL_ID, 5000000000ULL);
        t.commit(OWNER, k12(&p, sizeof(p)));
        t.ticks(3);
        EXPECT_EQ(t.reveal(OWNER, p), QPQV_ERR_WRONG_SECRET);
        EXPECT_EQ(t.cancel(GUARDIAN, f.vaultId, guess, 0).returnCode, QPQV_ERR_INSUFFICIENT_FEE);
        EXPECT_EQ(t.cancel(OWNER, f.vaultId, guess).returnCode, QPQV_ERR_WRONG_SECRET);
        EXPECT_EQ(t.create(OWNER, f.vaultId, guess, D0, QPQV_CREATE_FEE), QPQV_ERR_VAULT_EXISTS);
    }
    EXPECT_EQ(t.finalize(OWNER, f.vaultId).returnCode, QPQV_ERR_NO_CLAIM);
    EXPECT_EQ(t.getVault(f.vaultId).vault.balance, 5000000000ULL);
    EXPECT_EQ(t.getVault(f.vaultId).vault.lock, f.l0);

    // 3. The real owner withdraws (fees from a fresh wallet). The attacker sees the
    //    reveal and races it while impersonating the owner itself: still loses.
    const id freshFeeWallet(20, 20, 20, 20);
    t.fund(freshFeeWallet, 100000000LL);
    auto owner = pre(f.vaultId, f.s0, OWNER_DEST, f.l1, 5000000000ULL);
    EXPECT_EQ(t.commitAndReveal(freshFeeWallet, owner), QPQV_SUCCESS);
    auto evil = pre(f.vaultId, f.s0, ATTACKER_DEST, NULL_ID, 5000000000ULL);
    forgeTransfer(freshFeeWallet, OWNER, 20000000);  // steal fees again, sign as owner again
    EXPECT_EQ(t.commitAndReveal(OWNER, evil), QPQV_ERR_COMMIT_AFTER_SEEN);
    t.ticks(D0 + 50);
    EXPECT_EQ(t.finalize(OWNER, f.vaultId).returnCode, QPQV_SUCCESS);
    EXPECT_EQ(getBalance(OWNER_DEST), 5000000000LL);
    EXPECT_EQ(getBalance(ATTACKER_DEST), 0);
    t.checkInvariant();
}

TEST(ContractQPQV, QuantumPayoutToPlainIdentityIsStillExposed)
{
    // Documents the limit of a contract-only fix: once QU is paid OUT of the vault
    // to an ordinary FourQ identity, a quantum attacker can take it from there.
    // Until Qubic itself moves to post-quantum signatures, withdraw only when you
    // are about to spend, or keep value inside vaults.
    ContractTestingQpqv t; Fixture f;
    t.fund(OWNER, 10000000000LL);
    t.create(OWNER, f.vaultId, f.l0, D0 + 20, QPQV_CREATE_FEE + 1000000000ULL);
    auto p = pre(f.vaultId, f.s0, OWNER_DEST, f.l1, 1000000000ULL);
    EXPECT_EQ(t.commitAndReveal(OWNER, p), QPQV_SUCCESS);
    t.ticks(D0 + 20);
    EXPECT_EQ(t.finalize(OWNER, f.vaultId).returnCode, QPQV_SUCCESS);
    EXPECT_EQ(getBalance(OWNER_DEST), 1000000000LL);
    forgeTransfer(OWNER_DEST, QUANTUM_LOOT, getBalance(OWNER_DEST));
    EXPECT_EQ(getBalance(OWNER_DEST), 0);   // exposed the moment it left the vault
}

TEST(ContractQPQV, CommitDepositGoesBackToCommitterNotRevealer)
{
    ContractTestingQpqv t; Fixture f;
    t.fund(OWNER, 10000000000LL);
    t.fund(RELAYER, 100000000LL);
    t.create(OWNER, f.vaultId, f.l0, D0 + 20, QPQV_CREATE_FEE + 1000);
    auto p = pre(f.vaultId, f.s0, OWNER_DEST, f.l1, 1);
    EXPECT_EQ(t.commit(RELAYER, k12(&p, sizeof(p))), QPQV_SUCCESS);
    t.ticks(QPQV_MIN_COMMIT_AGE_TICKS);
    sint64 ownerBefore = getBalance(OWNER);
    EXPECT_EQ(t.reveal(OWNER, p), QPQV_SUCCESS);
    EXPECT_EQ(getBalance(RELAYER), 100000000LL - (sint64)QPQV_COMMIT_FEE);
    EXPECT_EQ(getBalance(OWNER), ownerBefore - (sint64)QPQV_REVEAL_FEE);
    t.checkInvariant();
}

// ---------------------------------------------------------------- external review findings (PRIMEQUBIC, commit 265daf2)

TEST(ContractQPQV, PayoutToContractItselfKeepsBooksStraight)
{
    // Finding 1: destination = the QPQV contract. Must not orphan QU.
    ContractTestingQpqv t; Fixture f;
    const uint32 D = QPQV_MIN_DELAY_TICKS;
    t.fund(OWNER, 10000000000LL);
    t.fund(RELAYER, 100000000LL);
    EXPECT_EQ(t.create(OWNER, f.vaultId, f.l0, D, QPQV_CREATE_FEE + 5000000000ULL), QPQV_SUCCESS);
    auto p = pre(f.vaultId, f.s0, QPQV_ID, f.l1, 2000000000ULL);
    EXPECT_EQ(t.commitAndReveal(RELAYER, p), QPQV_SUCCESS);
    t.ticks(D);
    auto fo = t.finalize(RELAYER, f.vaultId);
    EXPECT_EQ(fo.returnCode, QPQV_SUCCESS);
    EXPECT_EQ(fo.paid, 0ULL);                                       // treated as "keep it in the vault"
    EXPECT_EQ(t.getVault(f.vaultId).vault.balance, 5000000000ULL);
    EXPECT_EQ(t.getVault(f.vaultId).vault.lock, f.l1);              // lock still rotates
    t.checkInvariant();

    // Closing to the contract itself is refused (it would strand the balance).
    auto close = pre(f.vaultId, f.s1, QPQV_ID, NULL_ID, 0);
    EXPECT_EQ(t.commitAndReveal(RELAYER, close), QPQV_ERR_INVALID_PARAMS);
    t.checkInvariant();
}

TEST(ContractQPQV, FullClaimTableCannotLeakSecret)
{
    // Finding 2: the attacker fills EVERY other vault slot and opens a claim on each one
    // (the old separate claim table could be filled this way). Claims now live inside
    // their vault, so the owner's correct reveal must still open a claim.
    ContractTestingQpqv t; Fixture f;
    const uint32 D = QPQV_MIN_DELAY_TICKS;
    t.fund(ATTACKER, 100000000000000LL);   // 10^14 <= MAX_SUPPLY (see test helper rules)
    t.fund(OWNER, 10000000000LL);
    t.fund(RELAYER, 100000000LL);
    EXPECT_EQ(t.create(OWNER, f.vaultId, f.l0, D, QPQV_CREATE_FEE + 5000000000ULL), QPQV_SUCCESS);
    const uint64 n = QPQV_MAX_VAULTS - 1;   // every other vault slot; the old claim table had only 65,536 entries
    for (uint64 i = 0; i < n; i++)
    {
        id v(1000 + i, 7, 7, 7), s(2000 + i, 7, 7, 7), s2(3000 + i, 7, 7, 7);
        t.create(ATTACKER, v, lockOf(s), QPQV_MAX_DELAY_TICKS, QPQV_CREATE_FEE + 1);
        auto ap = pre(v, s, NULL_ID, lockOf(s2), 0);
        t.commit(ATTACKER, k12(&ap, sizeof(ap)), 2000000000LL);
    }
    t.ticks(QPQV_MIN_COMMIT_AGE_TICKS);
    uint64 opened = 0;
    for (uint64 i = 0; i < n; i++)
    {
        id v(1000 + i, 7, 7, 7), s(2000 + i, 7, 7, 7), s2(3000 + i, 7, 7, 7);
        auto ap = pre(v, s, NULL_ID, lockOf(s2), 0);
        if (t.reveal(ATTACKER, ap) == QPQV_SUCCESS) opened++;
    }
    EXPECT_EQ(opened, n);
    auto p = pre(f.vaultId, f.s0, OWNER_DEST, f.l1, 1000ULL);
    EXPECT_EQ(t.commitAndReveal(RELAYER, p), QPQV_SUCCESS);
    t.checkInvariant();
}

TEST(ContractQPQV, EarlyBroadcastRevealCannotBeFrontRun)
{
    // Qubic accepts transactions for future ticks (pending pool of about 10 minutes,
    // 2,666 ticks). A reveal broadcast for a far-off tick is visible long before it lands.
    // The attacker commits and reveals in between; the window must outlast the horizon
    // so the owner's older commit still lands in time and takes the claim back.
    ContractTestingQpqv t; Fixture f;
    const uint32 D = QPQV_MIN_DELAY_TICKS;
    const uint32 horizon = 2666;
    EXPECT_GE(D, horizon + 1);
    t.fund(OWNER, 10000000000LL);
    t.fund(ATTACKER, 100000000LL);
    t.create(OWNER, f.vaultId, f.l0, D, QPQV_CREATE_FEE + 1000000000ULL);
    auto owner = pre(f.vaultId, f.s0, OWNER_DEST, f.l1, 1000000000ULL);
    t.commit(OWNER, k12(&owner, sizeof(owner)));
    t.ticks(QPQV_MIN_COMMIT_AGE_TICKS);
    // Owner broadcasts the reveal for tick now + horizon; attacker reads the secret at once.
    auto evil = pre(f.vaultId, f.s0, ATTACKER_DEST, id(66, 66, 66, 66), 1000000000ULL);
    EXPECT_EQ(t.commitAndReveal(ATTACKER, evil), QPQV_SUCCESS);       // attacker claim opens first
    t.ticks(horizon - QPQV_MIN_COMMIT_AGE_TICKS);
    EXPECT_EQ(t.finalize(ATTACKER, f.vaultId).returnCode, QPQV_ERR_WINDOW_OPEN);
    EXPECT_EQ(t.reveal(OWNER, owner), QPQV_SUCCESS);                  // owner reveal finally lands
    t.ticks(D);
    EXPECT_EQ(t.finalize(OWNER, f.vaultId).returnCode, QPQV_SUCCESS);
    EXPECT_EQ(getBalance(OWNER_DEST), 1000000000LL);
    EXPECT_EQ(getBalance(ATTACKER_DEST), 0);
    t.checkInvariant();
}

TEST(ContractQPQV, FailedRevealPublishesSecretButFirstSeenRuleBlocksAttacker)
{
    // A correct secret that reaches the chain in a FAILED reveal (here: the owner's
    // commit was never made) is recorded as seen. Commits made after that are useless.
    ContractTestingQpqv t; Fixture f;
    const uint32 D = QPQV_MIN_DELAY_TICKS;
    t.fund(OWNER, 10000000000LL);
    t.fund(ATTACKER, 100000000LL);
    t.fund(GUARDIAN, 100000000LL);
    t.create(OWNER, f.vaultId, f.l0, D, QPQV_CREATE_FEE + 1000000000ULL, lockOf(f.cancel0), lockOf(f.backup0));
    auto oops = pre(f.vaultId, f.s0, OWNER_DEST, f.l1, 1);
    EXPECT_EQ(t.reveal(OWNER, oops), QPQV_ERR_COMMIT_NOT_FOUND);       // wallet bug: no commit
    EXPECT_GE(t.getVault(f.vaultId).vault.secretSeenTick, 1U);
    auto evil = pre(f.vaultId, f.s0, ATTACKER_DEST, NULL_ID, 0);
    EXPECT_EQ(t.commitAndReveal(ATTACKER, evil), QPQV_ERR_COMMIT_AFTER_SEEN);
    t.ticks(D);
    EXPECT_EQ(t.finalize(ATTACKER, f.vaultId).returnCode, QPQV_ERR_NO_CLAIM);
    // Recovery: the guardian moves the vault to its backup lock.
    EXPECT_EQ(t.cancel(GUARDIAN, f.vaultId, f.cancel0).returnCode, QPQV_SUCCESS);
    EXPECT_EQ(t.getVault(f.vaultId).vault.secretSeenTick, 0U);
    EXPECT_EQ(getBalance(ATTACKER_DEST), 0);
    t.checkInvariant();
}

TEST(ContractQPQV, RefusedPayoutLeavesVaultAndClaimUntouched)
{
    // Review F1: Finalize must check qpi.transfer. Core refuses transfers to a contract
    // that is in an error state, not yet constructed or past destruction.
    ContractTestingQpqv t; Fixture f;
    t.fund(OWNER, 10000000000LL);
    t.create(OWNER, f.vaultId, f.l0, D0, QPQV_CREATE_FEE + 5000000000ULL);
    const id dest = refusingContractDestination();
    auto p = pre(f.vaultId, f.s0, dest, f.l1, 2000000000ULL);
    EXPECT_EQ(t.commitAndReveal(OWNER, p), QPQV_SUCCESS);
    t.ticks(D0);
    auto fo = t.finalize(OWNER, f.vaultId);
    EXPECT_EQ(fo.returnCode, QPQV_ERR_TRANSFER_FAILED);
    EXPECT_EQ(fo.paid, 0ULL);
    auto v = t.getVault(f.vaultId);
    EXPECT_EQ(v.vault.balance, 5000000000ULL);
    EXPECT_TRUE(v.hasClaim);
    EXPECT_EQ(v.vault.lock, f.l0);
    t.checkInvariant();
    // Once the destination can receive again, the same claim pays out.
    allowContractDestination(dest);
    fo = t.finalize(OWNER, f.vaultId);
    EXPECT_EQ(fo.returnCode, QPQV_SUCCESS);
    EXPECT_EQ(fo.paid, 2000000000ULL);
    EXPECT_EQ(getBalance(dest), 2000000000LL);
    EXPECT_EQ(t.getVault(f.vaultId).vault.balance, 3000000000ULL);
    t.checkInvariant();
}

TEST(ContractQPQV, ReviewF2AcceptanceAttackerCannotStealOwnerStillRecovers)
{
    // Review F2 acceptance test, on the v3 design (no guardian on the vault):
    // the owner's correct secret reaches the chain in a reveal that FAILS (sent too early),
    // the attacker commits its own action right after, and an END_EPOCH far past the commit
    // expiry runs. The attacker must not receive the funds, and the owner must still be
    // able to recover them with its original commit.
    ContractTestingQpqv t; Fixture f;
    t.fund(OWNER, 10000000000LL);
    t.fund(ATTACKER, 100000000LL);
    t.create(OWNER, f.vaultId, f.l0, D0, QPQV_CREATE_FEE + 5000000000ULL);
    auto owner = pre(f.vaultId, f.s0, OWNER_DEST, f.l1, 5000000000ULL);
    id h = k12(&owner, sizeof(owner));
    EXPECT_EQ(t.commit(OWNER, h), QPQV_SUCCESS);
    t.ticks(1);
    EXPECT_EQ(t.reveal(OWNER, owner), QPQV_ERR_COMMIT_TOO_YOUNG);         // secret now public
    t.ticks(3);
    auto evil = pre(f.vaultId, f.s0, ATTACKER_DEST, id(66, 66, 66, 66), 5000000000ULL);
    EXPECT_EQ(t.commit(ATTACKER, k12(&evil, sizeof(evil))), QPQV_SUCCESS);
    t.ticks(QPQV_COMMIT_EXPIRY_TICKS + 2);
    t.endEpoch();
    EXPECT_FALSE(t.getCommit(h).exists);                                  // moved out of the shared table
    EXPECT_TRUE(t.getCommit(h, f.vaultId).exists);                        // ...into the vault pin slot
    EXPECT_TRUE(t.getCommit(h, f.vaultId).pinned);
    EXPECT_FALSE(t.getCommit(k12(&evil, sizeof(evil))).exists);           // attacker commit pruned
    EXPECT_EQ(t.reveal(ATTACKER, evil), QPQV_ERR_COMMIT_NOT_FOUND);
    auto evil2 = pre(f.vaultId, f.s0, ATTACKER_DEST, id(67, 67, 67, 67), 5000000000ULL);
    EXPECT_EQ(t.commitAndReveal(ATTACKER, evil2), QPQV_ERR_COMMIT_AFTER_SEEN);
    EXPECT_EQ(t.reveal(OWNER, owner), QPQV_SUCCESS);                      // owner recovers
    t.ticks(D0);
    EXPECT_EQ(t.finalize(OWNER, f.vaultId).returnCode, QPQV_SUCCESS);
    EXPECT_EQ(getBalance(OWNER_DEST), 5000000000LL);
    EXPECT_EQ(getBalance(ATTACKER_DEST), 0);
    t.checkInvariant();
}

TEST(ContractQPQV, LimitDroppedRevealNeverRebroadcastLosesWithoutGuardian)
{
    // Documents a liveness assumption, not a bug that is fixed. A reveal that is broadcast but
    // NEVER executed is seen off-chain, so the first-seen rule cannot record it. If the owner
    // (or a watchtower holding the reveal) never rebroadcasts it during the attacker's whole
    // window, the attacker's claim completes. With a guardian, the guardian cancels instead.
    for (int guarded = 0; guarded < 2; guarded++)
    {
        ContractTestingQpqv t; Fixture f;
        t.fund(OWNER, 10000000000LL);
        t.fund(ATTACKER, 100000000LL);
        t.fund(GUARDIAN, 100000000LL);
        t.create(OWNER, f.vaultId, f.l0, D0, QPQV_CREATE_FEE + 5000000000ULL,
                 guarded ? lockOf(f.cancel0) : NULL_ID, guarded ? lockOf(f.backup0) : NULL_ID);
        auto owner = pre(f.vaultId, f.s0, OWNER_DEST, f.l1, 5000000000ULL);
        t.commit(OWNER, k12(&owner, sizeof(owner)));
        t.ticks(QPQV_MIN_COMMIT_AGE_TICKS);
        // owner's reveal is broadcast and dropped; the owner then goes silent
        auto evil = pre(f.vaultId, f.s0, ATTACKER_DEST, NULL_ID, 0);
        EXPECT_EQ(t.commitAndReveal(ATTACKER, evil), QPQV_SUCCESS);
        if (guarded)
        {
            EXPECT_EQ(t.cancel(GUARDIAN, f.vaultId, f.cancel0).returnCode, QPQV_SUCCESS);
        }
        t.ticks(D0);
        auto fo = t.finalize(ATTACKER, f.vaultId);
        if (guarded)
        {
            EXPECT_EQ(fo.returnCode, QPQV_ERR_NO_CLAIM);
            EXPECT_EQ(getBalance(ATTACKER_DEST), 0);
        }
        else
        {
            EXPECT_EQ(fo.returnCode, QPQV_SUCCESS);
            EXPECT_EQ(getBalance(ATTACKER_DEST), 5000000000LL);   // the residual risk, stated plainly
        }
        t.checkInvariant();
    }
}

TEST(ContractQPQV, RefusedDepositRefundKeepsBooksStraight)
{
    // A contract can commit on someone's behalf; if it cannot receive when the deposit is
    // refunded, the deposit must still be accounted for (it moves to the fee pool).
    ContractTestingQpqv t; Fixture f;
    t.fund(OWNER, 10000000000LL);
    t.create(OWNER, f.vaultId, f.l0, D0, QPQV_CREATE_FEE + 1000);
    const id committer = refusingContractDestination();
    t.fund(committer, 100000000LL);
    auto p = pre(f.vaultId, f.s0, OWNER_DEST, f.l1, 1);
    EXPECT_EQ(t.commit(committer, k12(&p, sizeof(p))), QPQV_SUCCESS);
    t.ticks(QPQV_MIN_COMMIT_AGE_TICKS);
    uint64 forfeitedBefore = t.state()->totalForfeited;
    EXPECT_EQ(t.reveal(OWNER, p), QPQV_SUCCESS);
    EXPECT_EQ(t.state()->totalForfeited, forfeitedBefore + QPQV_COMMIT_DEPOSIT_BASE);
    t.checkInvariant();
    allowContractDestination(committer);
}

// ---------------------------------------------------------------- QU sent to the contract address

TEST(ContractQPQV, PlainTransferByMistakeIsSentBack)
{
    // Someone sends QU straight to the QPQV address instead of calling Deposit.
    ContractTestingQpqv t; Fixture f;
    const id clumsy(21, 21, 21, 21);
    t.fund(OWNER, 10000000000LL);
    t.fund(clumsy, 7000000000LL);
    t.create(OWNER, f.vaultId, f.l0, D0, QPQV_CREATE_FEE + 1000);
    uint64 poolBefore = t.state()->feePool;
    transferToQpqv(clumsy, 7000000000LL, QPI::TransferType::standardTransaction);
    EXPECT_EQ(getBalance(clumsy), 7000000000LL);                   // all of it came back
    EXPECT_EQ(t.state()->totalReturnedTransfers, 7000000000ULL);
    EXPECT_EQ(t.state()->feePool, poolBefore);
    EXPECT_EQ(t.getVault(f.vaultId).vault.balance, 1000ULL);       // no vault was touched
    t.checkInvariant();
}

TEST(ContractQPQV, UnsolicitedQuFromContractsAreBookedNotLost)
{
    // Core forbids paying a contract back from inside the callback, so QU from another
    // contract (a qpi.transfer, a donation, dividends) can't be returned: they go to the fee pool.
    ContractTestingQpqv t; Fixture f;
    const id otherContract(5, 0, 0, 0);
    t.fund(OWNER, 10000000000LL);
    t.fund(otherContract, 3000LL);
    t.create(OWNER, f.vaultId, f.l0, D0, QPQV_CREATE_FEE + 1000);
    uint64 poolBefore = t.state()->feePool;
    transferToQpqv(otherContract, 1000, QPI::TransferType::qpiTransfer);
    transferToQpqv(otherContract, 1000, QPI::TransferType::revenueDonation);
    transferToQpqv(otherContract, 1000, QPI::TransferType::standardTransaction);   // return refused, booked
    EXPECT_EQ(t.state()->feePool, poolBefore + 3000);
    EXPECT_EQ(t.state()->totalUnsolicitedIncome, 3000ULL);
    EXPECT_EQ(t.state()->totalReturnedTransfers, 0ULL);
    t.checkInvariant();
}

TEST(ContractQPQV, ProcedureRewardsAreNotCountedTwice)
{
    // Invocation rewards also pass through POST_INCOMING_TRANSFER. They must be booked once,
    // by the procedure, and never returned or added to the pool by the callback.
    ContractTestingQpqv t; Fixture f;
    t.fund(OWNER, 10000000000LL);
    EXPECT_EQ(t.create(OWNER, f.vaultId, f.l0, D0, QPQV_CREATE_FEE + 5000), QPQV_SUCCESS);
    EXPECT_EQ(t.deposit(OWNER, f.vaultId, QPQV_DEPOSIT_FEE + 7000), QPQV_SUCCESS);
    EXPECT_EQ(t.state()->totalUnsolicitedIncome, 0ULL);
    EXPECT_EQ(t.state()->totalReturnedTransfers, 0ULL);
    EXPECT_EQ(t.getVault(f.vaultId).vault.balance, 12000ULL);
    t.checkInvariant();
}

// F9 attack, shared by the F9 tests below. Preimages are rebuilt from the index instead of
// being stored, so no container of 32-byte-aligned structs is involved.
static QPQV::CommitPreimage f9Spam(const id& v, const id& secret, uint64 i)
{
    return pre(v, secret, ATTACKER_DEST, id(i, 9, 9, 9), i);
}
static uint64 f9Attack(ContractTestingQpqv& t, const id& v, const id& secret, uint64 n)
{
    uint64 made = 0;
    for (uint64 i = 0; i < n; i++)
    {
        auto p = f9Spam(v, secret, i);
        if (t.commit(ATTACKER, k12(&p, sizeof(p)), (sint64)(QPQV_COMMIT_FEE + t.getInfo().currentCommitDeposit)) == QPQV_SUCCESS)
            made++;
    }
    t.ticks(1);
    for (uint64 i = 0; i < n; i++)
    {
        auto p = f9Spam(v, secret, i);
        t.reveal(ATTACKER, p);                                            // every one too early
    }
    return made;
}
// Progress markers, flushed, so a crash in the official harness shows the last step reached.
static void f9Step(const char* what)
{
    printf("    [F9] %s\n", what);
    fflush(stdout);
}

TEST(ContractQPQV, ReviewF9PinnedCommitsCannotFillCommitTable)
{
    // Review F9 acceptance: an attacker uses the secret of HIS OWN vault to get commits
    // pinned (revealed one tick too early) and tries to fill the shared commit table for good.
    // After commit expiry the table must have room again, every owner must still be able to
    // commit and withdraw, and the F2 acceptance test must still pass.
    ContractTestingQpqv t; Fixture f;
    t.fund(ATTACKER, 10000000000000LL);   // 10^13: enough for the attack, below core MAX_AMOUNT (10^15)
    t.fund(OWNER, 10000000000LL);
    t.create(OWNER, f.vaultId, f.l0, D0, QPQV_CREATE_FEE + 5000000000ULL);
    const id attackerVault(77, 77, 77, 77), attackerSecret(78, 78, 78, 78);
    EXPECT_EQ(t.create(ATTACKER, attackerVault, lockOf(attackerSecret), D0, QPQV_CREATE_FEE + 1), QPQV_SUCCESS);

    f9Step("attack: commit and reveal-too-early x 65536");
    EXPECT_EQ(f9Attack(t, attackerVault, attackerSecret, QPQV_MAX_COMMITS), QPQV_MAX_COMMITS);
    f9Step("advance past expiry, END_EPOCH");
    t.ticks(QPQV_COMMIT_EXPIRY_TICKS + 2);
    t.endEpoch();
    f9Step("getInfo");
    EXPECT_GE(QPQV_MAX_COMMITS - t.getInfo().numberOfCommits, 1ULL);      // the table has room again
    printf("    commits left after expiry: %llu / %llu\n", (unsigned long long)t.getInfo().numberOfCommits, (unsigned long long)QPQV_MAX_COMMITS);

    f9Step("getVault(owner vault)");
    EXPECT_TRUE(t.getVault(f.vaultId).exists);
    f9Step("getVault(attacker vault, holds a pin)");
    EXPECT_TRUE(t.getVault(attackerVault).vault.hasPin);                  // at most one pin, in his own vault
    f9Step("owner commit and reveal");
    auto owner = pre(f.vaultId, f.s0, OWNER_DEST, f.l1, 5000000000ULL);
    EXPECT_EQ(t.commitAndReveal(OWNER, owner), QPQV_SUCCESS);             // owners can still commit
    f9Step("owner finalize");
    t.ticks(D0);
    EXPECT_EQ(t.finalize(OWNER, f.vaultId).returnCode, QPQV_SUCCESS);     // ...and withdraw
    EXPECT_EQ(getBalance(OWNER_DEST), 5000000000LL);
    t.checkInvariant();
    f9Step("end of test body");
}

TEST(ContractQPQV, DiagGetVaultOnPinnedVaultAfterEndEpochSmall)
{
    // Diagnostic for the official-harness crash: same steps as the F9 test, with 3 commits
    // instead of 65,536. If this passes and the F9 test crashes, scale matters.
    ContractTestingQpqv t;
    t.fund(ATTACKER, 1000000000000LL);
    const id attackerVault(77, 77, 77, 77), attackerSecret(78, 78, 78, 78);
    EXPECT_EQ(t.create(ATTACKER, attackerVault, lockOf(attackerSecret), D0, QPQV_CREATE_FEE + 1), QPQV_SUCCESS);
    EXPECT_EQ(f9Attack(t, attackerVault, attackerSecret, 3), 3ULL);
    t.ticks(QPQV_COMMIT_EXPIRY_TICKS + 2);
    t.endEpoch();
    f9Step("small: getVault(attacker vault, holds a pin) after END_EPOCH");
    auto v = t.getVault(attackerVault);
    EXPECT_TRUE(v.exists);
    EXPECT_TRUE(v.vault.hasPin);
    EXPECT_EQ(t.getInfo().numberOfCommits, 0ULL);
    t.checkInvariant();
}

TEST(ContractQPQV, DiagGetVaultOnPinnedVaultWithoutEndEpoch)
{
    // Diagnostic: full-size attack, but no END_EPOCH. If this passes and the F9 test crashes,
    // END_EPOCH on a full table matters.
    ContractTestingQpqv t;
    t.fund(ATTACKER, 10000000000000LL);   // 10^13: enough for the attack, below core MAX_AMOUNT (10^15)
    const id attackerVault(77, 77, 77, 77), attackerSecret(78, 78, 78, 78);
    EXPECT_EQ(t.create(ATTACKER, attackerVault, lockOf(attackerSecret), D0, QPQV_CREATE_FEE + 1), QPQV_SUCCESS);
    EXPECT_EQ(f9Attack(t, attackerVault, attackerSecret, QPQV_MAX_COMMITS), QPQV_MAX_COMMITS);
    f9Step("no END_EPOCH: getVault(attacker vault, holds a pin)");
    auto v = t.getVault(attackerVault);
    EXPECT_TRUE(v.exists);
    EXPECT_TRUE(v.vault.hasPin);
    EXPECT_EQ(t.getInfo().numberOfCommits, QPQV_MAX_COMMITS - 1);         // one commit moved into the pin
    t.checkInvariant();
}

TEST(ContractQPQV, PinSlotKeepsOldestCommitAndIsReleasedOnLockChange)
{
    ContractTestingQpqv t; Fixture f;
    const id early(30, 30, 30, 30), late(31, 31, 31, 31);
    t.fund(OWNER, 10000000000LL);
    t.fund(early, 100000000LL);
    t.fund(late, 100000000LL);
    t.create(OWNER, f.vaultId, f.l0, D0, QPQV_CREATE_FEE + 5000000000ULL);
    auto a = pre(f.vaultId, f.s0, OWNER_DEST, f.l1, 1000);
    auto b = pre(f.vaultId, f.s0, OWNER_DEST, f.l1, 2000);
    id ha = k12(&a, sizeof(a)), hb = k12(&b, sizeof(b));
    EXPECT_EQ(t.commit(early, ha), QPQV_SUCCESS);                 // older commit
    t.ticks(1);
    EXPECT_EQ(t.commit(late, hb), QPQV_SUCCESS);                  // younger commit
    t.ticks(1);   // a commit from the very tick the secret is first seen counts as "after seen"
    // Younger one revealed too early first: it takes the empty pin slot.
    EXPECT_EQ(t.reveal(OWNER, b), QPQV_ERR_COMMIT_TOO_YOUNG);
    EXPECT_TRUE(t.getCommit(hb, f.vaultId).pinned);
    // Older one revealed too early: it takes the slot, the younger pin's deposit goes back.
    sint64 lateBefore = getBalance(late);
    EXPECT_EQ(t.reveal(OWNER, a), QPQV_ERR_COMMIT_TOO_YOUNG);
    EXPECT_TRUE(t.getCommit(ha, f.vaultId).pinned);
    EXPECT_FALSE(t.getCommit(hb, f.vaultId).exists);
    EXPECT_EQ(getBalance(late), lateBefore + (sint64)QPQV_COMMIT_DEPOSIT_BASE);
    t.checkInvariant();
    // The pinned commit can still be used once old enough; its deposit goes back to its committer.
    t.ticks(QPQV_MIN_COMMIT_AGE_TICKS);
    sint64 earlyBefore = getBalance(early);
    EXPECT_EQ(t.reveal(OWNER, a), QPQV_SUCCESS);
    EXPECT_EQ(getBalance(early), earlyBefore + (sint64)QPQV_COMMIT_DEPOSIT_BASE);
    EXPECT_FALSE(t.getVault(f.vaultId).vault.hasPin);
    t.checkInvariant();

    // A pin that is never used is released when the lock changes (here: by Finalize).
    t.ticks(D0);
    EXPECT_EQ(t.finalize(OWNER, f.vaultId).returnCode, QPQV_SUCCESS);
    auto c = pre(f.vaultId, f.s1, OWNER_DEST, f.l2, 1);
    auto d = pre(f.vaultId, f.s1, OWNER_DEST, f.l2, 2);
    t.commit(early, k12(&c, sizeof(c)));
    t.commit(early, k12(&d, sizeof(d)));
    t.ticks(1);
    EXPECT_EQ(t.reveal(OWNER, c), QPQV_ERR_COMMIT_TOO_YOUNG);     // c pinned
    t.ticks(QPQV_MIN_COMMIT_AGE_TICKS);
    EXPECT_EQ(t.reveal(OWNER, d), QPQV_SUCCESS);                  // d used; c stays pinned for this lock
    EXPECT_TRUE(t.getVault(f.vaultId).vault.hasPin);
    t.ticks(D0);
    earlyBefore = getBalance(early);
    EXPECT_EQ(t.finalize(OWNER, f.vaultId).returnCode, QPQV_SUCCESS);
    EXPECT_FALSE(t.getVault(f.vaultId).vault.hasPin);
    EXPECT_EQ(getBalance(early), earlyBefore + (sint64)QPQV_COMMIT_DEPOSIT_BASE);
    t.checkInvariant();
}

TEST(ContractQPQV, CancelReleasesPin)
{
    ContractTestingQpqv t; Fixture f;
    const id committer(32, 32, 32, 32);
    t.fund(OWNER, 10000000000LL);
    t.fund(GUARDIAN, 100000000LL);
    t.fund(committer, 100000000LL);
    t.create(OWNER, f.vaultId, f.l0, D0, QPQV_CREATE_FEE + 1000, lockOf(f.cancel0), lockOf(f.backup0));
    auto p = pre(f.vaultId, f.s0, OWNER_DEST, f.l1, 1);
    t.commit(committer, k12(&p, sizeof(p)));
    t.ticks(1);
    EXPECT_EQ(t.reveal(OWNER, p), QPQV_ERR_COMMIT_TOO_YOUNG);
    EXPECT_TRUE(t.getVault(f.vaultId).vault.hasPin);
    sint64 before = getBalance(committer);
    EXPECT_EQ(t.cancel(GUARDIAN, f.vaultId, f.cancel0).returnCode, QPQV_SUCCESS);
    EXPECT_FALSE(t.getVault(f.vaultId).vault.hasPin);
    EXPECT_EQ(getBalance(committer), before + (sint64)QPQV_COMMIT_DEPOSIT_BASE);
    t.checkInvariant();
}
