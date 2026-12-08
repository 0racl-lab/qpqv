#define NO_UEFI

// Diagnostic suite for the official-harness crash seen at commit 9d6c9ea
// (ReviewF9PinnedCommitsCannotFillCommitTable: SEH 0xc0000005 under MSVC).
//
// The original test combined two suspects that were removed together in e501e39:
//   V = a std::vector of 65,536 CommitPreimage (32-byte aligned, 224 bytes each), grown by push_back
//   B = an attacker balance of 10^16 QU, above core MAX_AMOUNT (10^15)
// and it was the only test that called getVault on the attacker's pinned vault after END_EPOCH (G).
//
// Each variant changes one thing. Run EACH in its own process, several times, e.g.
//   test.exe --gtest_filter=ContractQPQVCrashDiag.D1_VectorOnly --gtest_repeat=5
// so that a crash (or heap damage) in one variant cannot affect another.
//
//   D0  V + B + G        exact original: must crash, or the crash isn't reproducible this way
//   D1  V     + G        vector only
//   D2  V(reserved) + G  vector without reallocation (reserve before filling)
//   D3      B + G        balance only
//   D4  V + B, no G      original without getVault on the attacker vault (like PRIMEQUBIC's check)
//   D5  V, no contract   the vector alone, no QPQV calls: crash here means test/compiler, not contract
//
// Not part of the normal test runs. These pass in the Linux/macOS mock; only the official
// harness (MSVC) ever showed the crash.

#include "qpqv_test_helpers.h"
#include <vector>
#include <cstdint>

namespace
{
    struct Variant
    {
        bool useVector;
        bool reserve;
        bool overMaxBalance;
        bool getVaultOnAttacker;
    };

    void mark(const char* name, const char* step)
    {
        printf("    [%s] %s\n", name, step);
        fflush(stdout);
    }

    QPQV::CommitPreimage spamPreimage(const id& v, const id& secret, uint64 i)
    {
        return pre(v, secret, ATTACKER_DEST, id(i, 9, 9, 9), i);
    }

    void runVariant(const char* name, const Variant& var)
    {
        ContractTestingQpqv t; Fixture f;
        if (var.overMaxBalance)
        {
            t.fund(ATTACKER, 10000000000000000LL);   // 10^16, as in the original
        }
        else
        {
            t.fund(ATTACKER, 10000000000000LL);      // 10^13
        }
        t.fund(OWNER, 10000000000LL);
        t.create(OWNER, f.vaultId, f.l0, D0, QPQV_CREATE_FEE + 5000000000ULL);
        const id attackerVault(77, 77, 77, 77), attackerSecret(78, 78, 78, 78);
        EXPECT_EQ(t.create(ATTACKER, attackerVault, lockOf(attackerSecret), D0, QPQV_CREATE_FEE + 1), QPQV_SUCCESS);

        mark(name, "commits");
        std::vector<QPQV::CommitPreimage> spam;
        if (var.useVector && var.reserve)
        {
            spam.reserve(QPQV_MAX_COMMITS);
        }
        uint64 made = 0;
        for (uint64 i = 0; i < QPQV_MAX_COMMITS; i++)
        {
            auto p = spamPreimage(attackerVault, attackerSecret, i);
            if (t.commit(ATTACKER, k12(&p, sizeof(p)), (sint64)(QPQV_COMMIT_FEE + t.getInfo().currentCommitDeposit)) == QPQV_SUCCESS)
            {
                made++;
                if (var.useVector)
                {
                    spam.push_back(p);
                }
            }
        }
        EXPECT_EQ(made, QPQV_MAX_COMMITS);
        t.ticks(1);

        mark(name, "reveals");
        if (var.useVector)
        {
            for (auto& p : spam) t.reveal(ATTACKER, p);
        }
        else
        {
            for (uint64 i = 0; i < QPQV_MAX_COMMITS; i++)
            {
                auto p = spamPreimage(attackerVault, attackerSecret, i);
                t.reveal(ATTACKER, p);
            }
        }

        mark(name, "expiry + END_EPOCH");
        t.ticks(QPQV_COMMIT_EXPIRY_TICKS + 2);
        t.endEpoch();
        mark(name, "getInfo");
        EXPECT_EQ(t.getInfo().numberOfCommits, 0ULL);

        if (var.getVaultOnAttacker)
        {
            mark(name, "getVault(attacker vault, holds a pin)");
            EXPECT_TRUE(t.getVault(attackerVault).vault.hasPin);
        }
        mark(name, "owner commit, reveal, finalize");
        auto owner = pre(f.vaultId, f.s0, OWNER_DEST, f.l1, 5000000000ULL);
        EXPECT_EQ(t.commitAndReveal(OWNER, owner), QPQV_SUCCESS);
        t.ticks(D0);
        EXPECT_EQ(t.finalize(OWNER, f.vaultId).returnCode, QPQV_SUCCESS);
        t.checkInvariant();
        mark(name, "end of test body (vector destroyed next)");
    }
}

TEST(ContractQPQVCrashDiag, D0_ReproOriginal)       { runVariant("D0", { true,  false, true,  true  }); }
TEST(ContractQPQVCrashDiag, D1_VectorOnly)          { runVariant("D1", { true,  false, false, true  }); }
TEST(ContractQPQVCrashDiag, D2_VectorReserved)      { runVariant("D2", { true,  true,  false, true  }); }
TEST(ContractQPQVCrashDiag, D3_BalanceOnly)         { runVariant("D3", { false, false, true,  true  }); }
TEST(ContractQPQVCrashDiag, D4_OriginalNoGetVault)  { runVariant("D4", { true,  false, true,  false }); }

TEST(ContractQPQVCrashDiag, D5_VectorNoContract)
{
    // The vector on its own: same element type, same count, same growth, then the same
    // per-element work the tests do (copy, hash). No QPQV call at all.
    std::vector<QPQV::CommitPreimage> spam;
    const id v(77, 77, 77, 77), secret(78, 78, 78, 78);
    for (uint64 i = 0; i < QPQV_MAX_COMMITS; i++)
    {
        spam.push_back(spamPreimage(v, secret, i));
    }
    printf("    [D5] filled, data %% 32 = %llu\n", (unsigned long long)((unsigned long long)(uintptr_t)spam.data() % 32));
    fflush(stdout);
    id acc = NULL_ID;
    for (auto& p : spam)
    {
        QPQV::CommitPreimage copy = p;
        id h = k12(&copy, sizeof(copy));
        acc.u64._0 ^= h.u64._0;
    }
    EXPECT_TRUE(acc != NULL_ID);
    printf("    [D5] end of test body\n");
    fflush(stdout);
}
