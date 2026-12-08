// Shared fixture and helpers for QPQV tests.
//
// Rules for tests that must also run in the official qubic/core harness (MSVC):
//   - keep EVERY balance at or below MAX_SUPPLY (2 * 10^14). Core sizes entityCategoryPopulations
//     for MAX_SUPPLY < 2^48 and does not check: from 2^48 up a balance writes past the array, and
//     at 10^16 it corrupts the spectrumDigests pointer (the crash seen at 9d6c9ea). MAX_AMOUNT
//     (10^15) is NOT a safe bound. The mock fails any test that goes above MAX_SUPPLY;
//   - check that a call was executed (helpers return QPQV_TEST_NOT_EXECUTED otherwise) and fund callers;
//   - run at QPQV's construction epoch (the fixture does this).
#pragma once

#include "contract_testing.h"

static const id OWNER(1, 1, 1, 1);
static const id RELAYER(2, 2, 2, 2);
static const id ATTACKER(3, 3, 3, 3);
static const id OWNER_DEST(4, 4, 4, 4);
static const id ATTACKER_DEST(5, 5, 5, 5);
static const id GUARDIAN(6, 6, 6, 6);
static const id QPQV_ID(QPQV_CONTRACT_INDEX, 0, 0, 0);

static const id QUANTUM_LOOT(13, 13, 13, 13);

// Epoch at which QPQV is constructed. Core's notifyContractOfIncomingTransfer asserts the
// contract is constructed, so the fixture runs at this epoch (as core's own tests do).
static uint16 qpqvConstructionEpoch()
{
#ifdef QPQV_MOCK_HARNESS
    return QPQV_MOCK_CONSTRUCTION_EPOCH;
#else
    return contractDescriptions[QPQV_CONTRACT_INDEX].constructionEpoch;
#endif
}

// Quantum attacker capability: forge the FourQ signature of `from` and move its QU.
// (Shor gives the private key of any public identity; in Qubic the identity IS the public key.)
static void forgeTransfer(const id& from, const id& to, sint64 amount)
{
#ifdef QPQV_MOCK_HARNESS
    mockMoveEnergy(from, to, amount);
#else
    if (decreaseEnergy(spectrumIndex(from), amount)) increaseEnergy(to, amount);
#endif
}

// QU arriving at the contract outside a procedure: move the funds, then run the callback,
// as core does for a plain transaction or a transfer from another contract.
static void transferToQpqv(const id& from, sint64 amount, uint8 type)
{
    forgeTransfer(from, QPQV_ID, amount);
    notifyContractOfIncomingTransfer(from, QPQV_ID, amount, type);
}

// A contract address whose incoming transfers fail, as in core's __transfer for a contract
// that is in an error state, not yet constructed or past destruction.
static id refusingContractDestination()
{
#ifdef QPQV_MOCK_HARNESS
    const id dest(31, 0, 0, 0);
    g_refusingDestinations.push_back(dest);
    return dest;
#else
    // Official harness: QPUMP is constructed in epoch 238, so it cannot receive before that.
    // Only Finalize/Commit run while the epoch is moved back; no incoming-transfer notification does.
    system.epoch = 237;
    return id(QPUMP_CONTRACT_INDEX, 0, 0, 0);
#endif
}
static void allowContractDestination(const id& dest)
{
#ifdef QPQV_MOCK_HARNESS
    g_refusingDestinations.clear();
    (void)dest;
#else
    (void)dest;
    system.epoch = qpqvConstructionEpoch();
#endif
}

static_assert(sizeof(QPQV::CommitPreimage) == 224, "commit preimage layout must be 224 bytes, no padding");

constexpr uint16 FN_GET_VAULT = 1, FN_GET_COMMIT = 2, FN_COMPUTE = 3, FN_GET_INFO = 4;
constexpr uint16 PROC_CREATE = 1, PROC_DEPOSIT = 2, PROC_COMMIT = 3, PROC_REVEAL = 4, PROC_FINALIZE = 5, PROC_CANCEL = 6;
// Returned by the helpers when the harness did not execute the call at all
// (unknown identity or balance below the invocation reward). Without this an
// ignored call would read as QPQV_SUCCESS (0) from the zeroed output.
constexpr uint8 QPQV_TEST_NOT_EXECUTED = 255;

// Base challenge window used by the tests (the contract minimum).
constexpr uint32 D0 = QPQV_MIN_DELAY_TICKS;

constexpr sint64 COMMIT_COST = QPQV_COMMIT_FEE + QPQV_COMMIT_DEPOSIT_BASE;   // while the table is under 1/8 full

static id k12(const void* data, unsigned int len)
{
    id out;
    KangarooTwelve(data, len, &out, 32);
    return out;
}
static id lockOf(const id& secret) { return k12(&secret, 32); }

// Off-chain wallet derivation stand-in: secret_i from a subseed and index.
static id deriveSecret(const id& subseed, uint64 vaultIndex, uint64 i)
{
    struct { id subseed; uint64 tag; uint64 vaultIndex; uint64 i; uint64 pad; } d{ subseed, 0x5651505156515052ULL, vaultIndex, i, 0 };
    return k12(&d, sizeof(d));
}

class ContractTestingQpqv : protected ContractTesting
{
public:
    ContractTestingQpqv()
    {
        initEmptySpectrum();
        initEmptyUniverse();
        system.epoch = qpqvConstructionEpoch();
        system.tick = 1000000;
        INIT_CONTRACT(QPQV);
        callSystemProcedure(QPQV_CONTRACT_INDEX, INITIALIZE);
        checkContractExecCleanup();
    }
    ~ContractTestingQpqv() { checkContractExecCleanup(); }

    QPQV::StateData* state() { return (QPQV::StateData*)contractStates[QPQV_CONTRACT_INDEX]; }

    void fund(const id& u, sint64 a) { increaseEnergy(u, a); }
    void ticks(uint32 n) { system.tick += n; }
    void endEpoch() { callSystemProcedure(QPQV_CONTRACT_INDEX, END_EPOCH); }

    void checkInvariant()
    {
        EXPECT_EQ((uint64)getBalance(QPQV_ID), state()->totalLocked + state()->feePool + state()->totalCommitDeposits);
    }

    uint8 create(const id& who, const id& vaultId, const id& lock, uint32 delay, sint64 reward,
                 const id& cancelLock = NULL_ID, const id& backupLock = NULL_ID)
    {
        QPQV::CreateVault_input in{ vaultId, lock, cancelLock, backupLock, delay };
        QPQV::CreateVault_output out{};
        if (!invokeUserProcedure(QPQV_CONTRACT_INDEX, PROC_CREATE, in, out, who, reward)) return QPQV_TEST_NOT_EXECUTED;
        return out.returnCode;
    }
    uint8 deposit(const id& who, const id& vaultId, sint64 reward)
    {
        QPQV::Deposit_input in{ vaultId };
        QPQV::Deposit_output out{};
        if (!invokeUserProcedure(QPQV_CONTRACT_INDEX, PROC_DEPOSIT, in, out, who, reward)) return QPQV_TEST_NOT_EXECUTED;
        return out.returnCode;
    }
    uint8 commit(const id& who, const id& h, sint64 reward = COMMIT_COST)
    {
        QPQV::Commit_input in{ h };
        QPQV::Commit_output out{};
        if (!invokeUserProcedure(QPQV_CONTRACT_INDEX, PROC_COMMIT, in, out, who, reward)) return QPQV_TEST_NOT_EXECUTED;
        return out.returnCode;
    }
    uint8 reveal(const id& who, const QPQV::CommitPreimage& p, sint64 reward = QPQV_REVEAL_FEE)
    {
        QPQV::Reveal_input in{ p.vaultId, p.secret, p.destination, p.nextLock, p.nextCancelLock, p.nextBackupLock,
                               p.amount, p.newDelayTicks, p.guardianAction };
        QPQV::Reveal_output out{};
        if (!invokeUserProcedure(QPQV_CONTRACT_INDEX, PROC_REVEAL, in, out, who, reward)) return QPQV_TEST_NOT_EXECUTED;
        return out.returnCode;
    }
    QPQV::Finalize_output finalize(const id& who, const id& vaultId)
    {
        QPQV::Finalize_input in{ vaultId };
        QPQV::Finalize_output out{};
        if (!invokeUserProcedure(QPQV_CONTRACT_INDEX, PROC_FINALIZE, in, out, who, 0)) out.returnCode = QPQV_TEST_NOT_EXECUTED;
        return out;
    }
    QPQV::Cancel_output cancel(const id& who, const id& vaultId, const id& cancelSecret, sint64 reward = QPQV_CANCEL_FEE)
    {
        QPQV::Cancel_input in{ vaultId, cancelSecret };
        QPQV::Cancel_output out{};
        if (!invokeUserProcedure(QPQV_CONTRACT_INDEX, PROC_CANCEL, in, out, who, reward)) out.returnCode = QPQV_TEST_NOT_EXECUTED;
        return out;
    }
    QPQV::GetVault_output getVault(const id& vaultId)
    {
        QPQV::GetVault_input in{ vaultId };
        QPQV::GetVault_output out{};
        callFunction(QPQV_CONTRACT_INDEX, FN_GET_VAULT, in, out);
        return out;
    }
    QPQV::GetCommit_output getCommit(const id& h, const id& vaultId = NULL_ID)
    {
        QPQV::GetCommit_input in{ h, vaultId };
        QPQV::GetCommit_output out{};
        callFunction(QPQV_CONTRACT_INDEX, FN_GET_COMMIT, in, out);
        return out;
    }
    QPQV::GetInfo_output getInfo()
    {
        QPQV::GetInfo_input in{};
        QPQV::GetInfo_output out{};
        callFunction(QPQV_CONTRACT_INDEX, FN_GET_INFO, in, out);
        return out;
    }
    QPQV::ComputeCommitHash_output compute(const QPQV::CommitPreimage& p)
    {
        QPQV::ComputeCommitHash_input in{ p };
        QPQV::ComputeCommitHash_output out{};
        callFunction(QPQV_CONTRACT_INDEX, FN_COMPUTE, in, out);
        return out;
    }

    // commit, age, reveal in one go
    uint8 commitAndReveal(const id& who, const QPQV::CommitPreimage& p)
    {
        commit(who, k12(&p, sizeof(p)));
        ticks(QPQV_MIN_COMMIT_AGE_TICKS);
        return reveal(who, p);
    }
};

static QPQV::CommitPreimage pre(const id& vaultId, const id& secret, const id& dest, const id& nextLock, uint64 amount, uint64 newDelay = 0)
{
    QPQV::CommitPreimage p{};
    p.vaultId = vaultId; p.secret = secret; p.destination = dest; p.nextLock = nextLock;
    p.amount = amount; p.newDelayTicks = newDelay; p.domain = QPQV_COMMIT_DOMAIN;
    return p;
}
static QPQV::CommitPreimage withGuardian(QPQV::CommitPreimage p, const id& nextCancel, const id& nextBackup)
{
    p.guardianAction = 1; p.nextCancelLock = nextCancel; p.nextBackupLock = nextBackup;
    return p;
}

struct Fixture
{
    id subseed = id(77, 88, 99, 111);
    id guardianSeed = id(500, 600, 700, 800);
    id vaultId = id(9, 9, 9, 9);
    id s0 = deriveSecret(subseed, 0, 0);
    id s1 = deriveSecret(subseed, 0, 1);
    id s2 = deriveSecret(subseed, 0, 2);
    id l0 = lockOf(s0), l1 = lockOf(s1), l2 = lockOf(s2);
    id cancel0 = deriveSecret(guardianSeed, 0, 0), backup0 = deriveSecret(guardianSeed, 0, 1);
    id cancel1 = deriveSecret(guardianSeed, 0, 2), backup1 = deriveSecret(guardianSeed, 0, 3);
};

