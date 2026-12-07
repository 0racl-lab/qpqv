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
    EXPECT_EQ(t.create(OWNER, f.vaultId, f.l0, 50, QPQV_CREATE_FEE + 5000000000ULL), QPQV_SUCCESS);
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

    t.ticks(50);
    auto fo = t.finalize(ATTACKER, f.vaultId);       // anyone may finalize, money still goes to OWNER_DEST
    EXPECT_EQ(fo.returnCode, QPQV_SUCCESS);
    EXPECT_EQ(fo.paid, 2000000000ULL);
    EXPECT_EQ(getBalance(OWNER_DEST), 2000000000LL);
    EXPECT_EQ(getBalance(ATTACKER), 0);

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
    t.create(OWNER, f.vaultId, f.l0, 50, QPQV_CREATE_FEE + 1000000000ULL);

    auto owner = pre(f.vaultId, f.s0, OWNER_DEST, f.l1, 1000000000ULL);
    EXPECT_EQ(t.commitAndReveal(OWNER, owner), QPQV_SUCCESS);

    // Attacker now knows s0 and builds its own claim with a younger commit.
    auto evil = pre(f.vaultId, f.s0, ATTACKER_DEST, id(66, 66, 66, 66), 1000000000ULL);
    EXPECT_EQ(t.commitAndReveal(ATTACKER, evil), QPQV_ERR_OLDER_CLAIM_EXISTS);

    t.ticks(50);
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
    t.create(OWNER, f.vaultId, f.l0, 50, QPQV_CREATE_FEE + 1000000000ULL);

    auto owner = pre(f.vaultId, f.s0, OWNER_DEST, f.l1, 1000000000ULL);
    t.commit(OWNER, k12(&owner, sizeof(owner)));
    t.ticks(3);

    auto evil = pre(f.vaultId, f.s0, ATTACKER_DEST, id(66, 66, 66, 66), 1000000000ULL);
    EXPECT_EQ(t.commitAndReveal(ATTACKER, evil), QPQV_SUCCESS);  // attacker gets a claim first
    t.ticks(10);
    EXPECT_EQ(t.reveal(OWNER, owner), QPQV_SUCCESS);              // older commit takes it over

    auto v = t.getVault(f.vaultId);
    EXPECT_EQ(v.claim.destination, OWNER_DEST);
    t.ticks(40);                                                  // window anchored to first reveal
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
    EXPECT_EQ(t.create(OWNER, f.vaultId, f.l0, 50, 10), QPQV_ERR_INSUFFICIENT_FEE);
    EXPECT_EQ(t.create(OWNER, f.vaultId, f.l0, 5, QPQV_CREATE_FEE), QPQV_ERR_INVALID_PARAMS);
    EXPECT_EQ(t.create(OWNER, NULL_ID, f.l0, 50, QPQV_CREATE_FEE), QPQV_ERR_INVALID_PARAMS);
    EXPECT_EQ(t.create(OWNER, f.vaultId, f.l0, 50, QPQV_CREATE_FEE, lockOf(f.cancel0), NULL_ID), QPQV_ERR_INVALID_PARAMS);
    EXPECT_EQ(getBalance(OWNER), 10000000000LL);       // all refunded
    EXPECT_EQ(t.create(OWNER, f.vaultId, f.l0, 50, QPQV_CREATE_FEE + 100), QPQV_SUCCESS);
    EXPECT_EQ(t.create(OWNER, f.vaultId, f.l0, 50, QPQV_CREATE_FEE + 100), QPQV_ERR_VAULT_EXISTS);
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
    t.create(OWNER, f.vaultId, f.l0, 20, QPQV_CREATE_FEE + 700);
    t.deposit(OWNER, f.vaultId, QPQV_DEPOSIT_FEE + 300);
    auto p = pre(f.vaultId, f.s0, OWNER_DEST, NULL_ID, 1);   // amount ignored on close
    EXPECT_EQ(t.commitAndReveal(OWNER, p), QPQV_SUCCESS);
    t.ticks(20);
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
    t.create(OWNER, f.vaultId, f.l0, 20, QPQV_CREATE_FEE + 700);
    auto p = pre(f.vaultId, f.s0, NULL_ID, NULL_ID, 0);
    EXPECT_EQ(t.commitAndReveal(OWNER, p), QPQV_ERR_INVALID_PARAMS);
}

TEST(ContractQPQV, RotationOnlyChangesLockAndDelay)
{
    ContractTestingQpqv t; Fixture f;
    t.fund(OWNER, 10000000000LL);
    t.create(OWNER, f.vaultId, f.l0, 20, QPQV_CREATE_FEE + 5000);
    auto p = pre(f.vaultId, f.s0, NULL_ID, f.l1, 999, 5000000);   // delay above max gets clamped
    EXPECT_EQ(t.commitAndReveal(OWNER, p), QPQV_SUCCESS);
    t.ticks(20);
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
    EXPECT_EQ(t.create(OWNER, f.vaultId, f.l0, 100, QPQV_CREATE_FEE + 1000000000ULL,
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

    t.ticks(100);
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
    t.ticks(100);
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
    t.create(OWNER, f.vaultId, f.l0, 100, QPQV_CREATE_FEE + 1000, lockOf(f.cancel0), lockOf(f.backup0));

    // Coercer tries to strip the guardian first, planning to withdraw later.
    auto strip = withGuardian(pre(f.vaultId, f.s0, NULL_ID, id(66, 66, 66, 66), 0), NULL_ID, NULL_ID);
    EXPECT_EQ(t.commitAndReveal(ATTACKER, strip), QPQV_SUCCESS);
    EXPECT_TRUE(t.getVault(f.vaultId).hasGuardian);        // not applied before Finalize
    EXPECT_EQ(t.cancel(GUARDIAN, f.vaultId, f.cancel0).returnCode, QPQV_SUCCESS);
    t.ticks(100);
    EXPECT_EQ(t.finalize(ATTACKER, f.vaultId).returnCode, QPQV_ERR_NO_CLAIM);
    EXPECT_EQ(t.getVault(f.vaultId).vault.lock, lockOf(f.backup0));
    t.checkInvariant();
}

TEST(ContractQPQV, OwnerCanReplaceGuardianWhenUncontested)
{
    ContractTestingQpqv t; Fixture f;
    t.fund(OWNER, 10000000000LL);
    t.create(OWNER, f.vaultId, f.l0, 30, QPQV_CREATE_FEE + 1000, lockOf(f.cancel0), lockOf(f.backup0));
    auto p = withGuardian(pre(f.vaultId, f.s0, NULL_ID, f.l1, 0), lockOf(f.cancel1), lockOf(f.backup1));
    EXPECT_EQ(t.commitAndReveal(OWNER, p), QPQV_SUCCESS);
    t.ticks(30);
    EXPECT_EQ(t.finalize(OWNER, f.vaultId).returnCode, QPQV_SUCCESS);
    auto v = t.getVault(f.vaultId);
    EXPECT_EQ(v.vault.cancelLock, lockOf(f.cancel1));
    EXPECT_EQ(v.vault.backupLock, lockOf(f.backup1));

    // Half-set guardian pair is ignored, guardian stays as it was.
    auto half = withGuardian(pre(f.vaultId, f.s1, NULL_ID, f.l2, 0), lockOf(f.cancel0), NULL_ID);
    EXPECT_EQ(t.commitAndReveal(OWNER, half), QPQV_SUCCESS);
    t.ticks(30);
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
    t.create(OWNER, f.vaultId, f.l0, 30, QPQV_CREATE_FEE + 1000, lockOf(f.cancel0), lockOf(f.backup0));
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
    t.fund(ATTACKER, 1000000000000000LL);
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
    t.create(OWNER, f.vaultId, f.l0, 20, QPQV_CREATE_FEE + 1000);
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
    t.create(OWNER, f.vaultId, f.l0, 50, QPQV_CREATE_FEE + 5000000000ULL, lockOf(f.cancel0), lockOf(f.backup0));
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
        EXPECT_EQ(t.create(OWNER, f.vaultId, guess, 50, QPQV_CREATE_FEE), QPQV_ERR_VAULT_EXISTS);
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
    EXPECT_EQ(t.commitAndReveal(OWNER, evil), QPQV_ERR_OLDER_CLAIM_EXISTS);
    t.ticks(50);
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
    t.create(OWNER, f.vaultId, f.l0, 20, QPQV_CREATE_FEE + 1000000000ULL);
    auto p = pre(f.vaultId, f.s0, OWNER_DEST, f.l1, 1000000000ULL);
    EXPECT_EQ(t.commitAndReveal(OWNER, p), QPQV_SUCCESS);
    t.ticks(20);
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
    t.create(OWNER, f.vaultId, f.l0, 20, QPQV_CREATE_FEE + 1000);
    auto p = pre(f.vaultId, f.s0, OWNER_DEST, f.l1, 1);
    EXPECT_EQ(t.commit(RELAYER, k12(&p, sizeof(p))), QPQV_SUCCESS);
    t.ticks(QPQV_MIN_COMMIT_AGE_TICKS);
    sint64 ownerBefore = getBalance(OWNER);
    EXPECT_EQ(t.reveal(OWNER, p), QPQV_SUCCESS);
    EXPECT_EQ(getBalance(RELAYER), 100000000LL - (sint64)QPQV_COMMIT_FEE);
    EXPECT_EQ(getBalance(OWNER), ownerBefore - (sint64)QPQV_REVEAL_FEE);
    t.checkInvariant();
}
