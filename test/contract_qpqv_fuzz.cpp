#define NO_UEFI

// Fuzz tests for QPQV.
//
// 1. FuzzRandomCalls: thousands of random calls with inputs drawn from pools
//    of meaningful and junk values (known vault ids, secrets, locks, NULL,
//    random ids, extreme amounts, wrong / exact / excessive rewards). After
//    every call the contract books and the total QU supply are checked.
//
// 2. FuzzAdversarial: honest owners run withdrawals by the wallet rules while
//    an attacker learns EVERY secret that is ever published (successful,
//    failed and dropped reveals, cancels), copies transactions, races
//    commits, spams, finalizes and cancels at random. On guarded vaults the
//    attacker also gets owner secrets by coercion. Properties:
//      - the attacker destination never receives a single QU,
//      - the books and the total supply stay consistent after every step,
//      - at the end every owner closes their vault and has received every QU
//        they deposited.
//
// Iterations: QPQV_FUZZ_SEEDS and QPQV_FUZZ_STEPS environment variables.

#include "qpqv_test_helpers.h"
#include <random>
#include <vector>
#include <cstdlib>
#include <algorithm>

static uint64 envOr(const char* name, uint64 def)
{
    const char* v = getenv(name);
    return v ? strtoull(v, nullptr, 10) : def;
}

static const id SPAMMER(7, 7, 7, 7);

class QpqvFuzz : public ContractTestingQpqv
{
public:
    std::mt19937_64 rng;
    std::vector<id> actors;
    sint64 totalSupply = 0;

    explicit QpqvFuzz(uint64 seed) : rng(seed) {}

    uint64 r(uint64 n) { return n ? rng() % n : 0; }
    bool chance(uint64 pct) { return r(100) < pct; }

    void track(const id& who)
    {
        for (auto& a : actors) if (a == who) return;
        actors.push_back(who);
    }

    void give(const id& who, sint64 amount)
    {
        fund(who, amount);
        totalSupply += amount;
        track(who);
    }

    // Books: vault balances, commit deposits, open-claim count and the contract balance agree.
    void checkBooks(const char* where)
    {
        uint64 sumVaults = 0, sumDeposits = 0, claimsOpen = 0;
        auto* s = state();
        for (sint64 i = s->vaults.nextElementIndex(NULL_INDEX); i != NULL_INDEX; i = s->vaults.nextElementIndex(i))
        {
            sumVaults += s->vaults.value(i).balance;
            if (s->vaults.value(i).hasClaim) claimsOpen++;
            if (s->vaults.value(i).hasPin) sumDeposits += s->vaults.value(i).pinnedCommit.deposit;
        }
        for (sint64 i = s->commits.nextElementIndex(NULL_INDEX); i != NULL_INDEX; i = s->commits.nextElementIndex(i))
        {
            sumDeposits += s->commits.value(i).deposit;
        }
        EXPECT_EQ(claimsOpen, s->openClaims);
        EXPECT_EQ(sumVaults, s->totalLocked);
        EXPECT_EQ(sumDeposits, s->totalCommitDeposits);
        EXPECT_EQ((uint64)getBalance(QPQV_ID), s->totalLocked + s->feePool + s->totalCommitDeposits);

        // Total supply: every QU is either with an actor, in the contract, burned or paid as dividends.
        sint64 held = getBalance(QPQV_ID);
        for (auto& a : actors) held += getBalance(a);
        EXPECT_EQ(held + (sint64)s->totalBurned + (sint64)s->totalDividends, totalSupply);
        for (auto& a : actors) EXPECT_GE(getBalance(a), 0);
        (void)where;
    }
};

// ============================================================================
// 1. Random calls
// ============================================================================

TEST(ContractQPQVFuzz, FuzzRandomCalls)
{
    const uint64 seeds = envOr("QPQV_FUZZ_SEEDS", 20);
    const uint64 steps = envOr("QPQV_FUZZ_STEPS", 4000);
    uint64 ok[7] = { 0 }, calls[7] = { 0 };   // per procedure: successes / attempts
    auto count = [&](int proc, uint8 rc) { calls[proc]++; if (rc == QPQV_SUCCESS) ok[proc]++; };

    for (uint64 seed = 1; seed <= seeds; seed++)
    {
        QpqvFuzz t(seed);
        const id people[] = { OWNER, RELAYER, ATTACKER, GUARDIAN, OWNER_DEST, ATTACKER_DEST };
        for (auto& p : people) t.give(p, 100000000000000LL);   // 10^14 <= MAX_SUPPLY

        // Pools of meaningful values.
        std::vector<id> vaultIds = { id(9, 9, 9, 9), id(10, 10, 10, 10), id(11, 11, 11, 11) };
        std::vector<id> secrets;
        for (uint64 i = 0; i < 8; i++) secrets.push_back(deriveSecret(id(seed, 1, 2, 3), 0, i));
        std::vector<id> locks;
        for (auto& s : secrets) locks.push_back(lockOf(s));
        std::vector<QPQV::CommitPreimage> committed;

        auto anyId = [&](bool allowSecret) -> id {
            switch (t.r(allowSecret ? 7 : 5))
            {
            case 0: return NULL_ID;
            case 1: return vaultIds[t.r(vaultIds.size())];
            case 2: return locks[t.r(locks.size())];
            case 3: return id(t.rng(), t.rng(), t.rng(), t.rng());
            case 4: return people[t.r(6)];
            default: return secrets[t.r(secrets.size())];
            }
        };
        auto anyAmount = [&]() -> uint64 {
            switch (t.r(6))
            {
            case 0: return 0;
            case 1: return 1;
            case 2: return t.r(1000000);
            case 3: return t.r(10000000000ULL);
            case 4: return 0xFFFFFFFFFFFFFFFFULL;
            default: return 0x7FFFFFFFFFFFFFFFULL;
            }
        };
        auto anyReward = [&](uint64 fee) -> sint64 {
            switch (t.r(5))
            {
            case 0: return 0;
            case 1: return (sint64)fee - 1;
            case 2: return (sint64)fee;
            case 3: return (sint64)fee + (sint64)t.r(5000000000ULL);
            default: return (sint64)t.r(100000);
            }
        };
        auto randomPreimage = [&]() {
            QPQV::CommitPreimage p{};
            p.vaultId = t.chance(80) ? vaultIds[t.r(vaultIds.size())] : anyId(false);
            p.secret = t.chance(80) ? secrets[t.r(secrets.size())] : anyId(true);
            p.destination = t.chance(70) ? people[t.r(6)] : anyId(false);
            p.nextLock = t.chance(80) ? locks[t.r(locks.size())] : anyId(false);
            p.nextCancelLock = anyId(false);
            p.nextBackupLock = anyId(false);
            p.amount = anyAmount();
            p.newDelayTicks = t.chance(50) ? 0 : anyAmount();
            p.guardianAction = t.r(3);
            p.domain = t.chance(95) ? QPQV_COMMIT_DOMAIN : t.rng();
            t.track(p.destination);   // so the supply check sees QU paid to arbitrary ids
            return p;
        };

        for (uint64 step = 0; step < steps; step++)
        {
            const id who = people[t.r(6)];
            switch (t.r(9))
            {
            case 0:
                count(1, t.create(who, t.chance(80) ? vaultIds[t.r(vaultIds.size())] : anyId(false),
                         t.chance(80) ? locks[t.r(locks.size())] : anyId(false),
                         (uint32)(t.chance(80) ? QPQV_MIN_DELAY_TICKS + t.r(200) : t.rng()),
                         anyReward(QPQV_CREATE_FEE),
                         t.chance(50) ? locks[t.r(locks.size())] : NULL_ID,
                         t.chance(50) ? locks[t.r(locks.size())] : NULL_ID));
                break;
            case 1:
                count(2, t.deposit(who, t.chance(80) ? vaultIds[t.r(vaultIds.size())] : anyId(false), anyReward(QPQV_DEPOSIT_FEE)));
                break;
            case 2:
            case 3:
            {
                auto p = randomPreimage();
                committed.push_back(p);
                count(3, t.commit(who, t.chance(90) ? k12(&p, sizeof(p)) : anyId(true),
                         anyReward(QPQV_COMMIT_FEE + t.getInfo().currentCommitDeposit)));
                break;
            }
            case 4:
            case 5:
            {
                auto p = (!committed.empty() && t.chance(80)) ? committed[t.r(committed.size())] : randomPreimage();
                count(4, t.reveal(who, p, anyReward(QPQV_REVEAL_FEE)));
                break;
            }
            case 6:
                count(5, t.finalize(who, t.chance(90) ? vaultIds[t.r(vaultIds.size())] : anyId(false)).returnCode);
                break;
            case 7:
                count(6, t.cancel(who, t.chance(90) ? vaultIds[t.r(vaultIds.size())] : anyId(false), anyId(true),
                         anyReward(QPQV_CANCEL_FEE)).returnCode);
                break;
            default:
                if (t.chance(2)) t.endEpoch();
                break;
            }
            t.ticks((uint32)(t.chance(5) ? QPQV_MIN_DELAY_TICKS + t.r(300) : t.r(30)));
            t.checkBooks("random call");
        }
    }

    const char* names[7] = { "", "CreateVault", "Deposit", "Commit", "Reveal", "Finalize", "Cancel" };
    printf("    random-call coverage (successes / attempts):");
    for (int i = 1; i < 7; i++) printf(" %s %llu/%llu", names[i], (unsigned long long)ok[i], (unsigned long long)calls[i]);
    printf("\n");
    // Every procedure must have been driven down its success path, or the fuzzer is too shallow.
    for (int i = 1; i < 7; i++) EXPECT_GE(ok[i], 1ULL);
}

// ============================================================================
// 2. Adversarial scenarios
// ============================================================================

namespace
{
    enum Phase { IDLE, COMMITTED, CLAIM_OPEN, COERCED, CLOSED };

    struct OwnerSim
    {
        id vaultId;
        id seed;
        id guardianSeed;
        bool guarded = false;
        uint64 idx = 0;             // current owner secret index
        uint64 gen = 0;             // current guardian generation
        Phase phase = IDLE;
        QPQV::CommitPreimage pending{};
        uint32 commitTick = 0;
        uint64 deposited = 0;       // everything the owner ever put in
        uint32 drops = 0;           // consecutive dropped reveals (owner keeps re-broadcasting)
        // guardian restore after a cancel
        bool restoring = false;
        QPQV::CommitPreimage restore{};
        uint32 restoreCommitTick = 0;
        bool restoreRevealed = false;

        id secret(uint64 i) const { return deriveSecret(seed, 0, i); }
        id cancelSecret(uint64 g) const { return deriveSecret(guardianSeed, g, 0); }
        id backupSecret(uint64 g) const { return deriveSecret(guardianSeed, g, 1); }
    };

    struct AttackPlan
    {
        QPQV::CommitPreimage p;
        uint32 commitTick;
        bool revealed;
    };
}

// quantum == true: the attacker can also forge any FourQ signature. Every attacker
// transaction is sent AS a random honest identity (owner, relayer, guardian, spammer),
// and it keeps stealing QU from those plain wallets into QUANTUM_LOOT. Vault funds
// must still only ever reach the owner. OWNER_DEST is deliberately not drained so
// the end-of-run "owners got everything back" check stays meaningful; see the unit
// test QuantumPayoutToPlainIdentityIsStillExposed for why that matters.
static void runAdversarial(bool quantum)
{
    const uint64 seeds = envOr("QPQV_FUZZ_SEEDS", 20);
    const uint64 steps = envOr("QPQV_FUZZ_STEPS", 4000);
    uint64 honestPayouts = 0, attackerClaimsOpened = 0, guardianCancels = 0, droppedReveals = 0, coercions = 0, quantumThefts = 0;

    for (uint64 seed = 1; seed <= seeds; seed++)
    {
        QpqvFuzz t(seed * 7919);
        const sint64 bank = 100000000000000LL;   // 10^14 <= MAX_SUPPLY
        t.give(OWNER, bank);
        t.give(RELAYER, bank);
        t.give(ATTACKER, bank);
        t.give(GUARDIAN, bank);
        t.give(SPAMMER, bank);
        t.give(OWNER_DEST, 0);
        t.give(ATTACKER_DEST, 0);
        t.give(QUANTUM_LOOT, 0);
        const id forgeable[] = { OWNER, RELAYER, GUARDIAN, SPAMMER, ATTACKER };
        // Identity the attacker signs as: itself, or (quantum) anyone it likes.
        auto atk = [&]() -> id { return quantum ? forgeable[t.r(5)] : ATTACKER; };

        std::vector<OwnerSim> owners(4);
        for (uint64 v = 0; v < owners.size(); v++)
        {
            auto& o = owners[v];
            o.vaultId = id(seed, v, 100, 100);
            o.seed = id(seed, v, 200, 200);
            o.guardianSeed = id(seed, v, 300, 300);
            o.guarded = (v % 2 == 0);
            uint64 amount = 1000000000ULL + t.r(1000000000ULL);
            uint32 delay = (uint32)(QPQV_MIN_DELAY_TICKS + t.r(60));
            EXPECT_EQ(t.create(OWNER, o.vaultId, lockOf(o.secret(0)), delay, (sint64)(QPQV_CREATE_FEE + amount),
                               o.guarded ? lockOf(o.cancelSecret(0)) : NULL_ID,
                               o.guarded ? lockOf(o.backupSecret(0)) : NULL_ID), QPQV_SUCCESS);
            o.deposited = amount;
        }

        // Everything the attacker has seen: (vault, secret) pairs and cancel secrets.
        std::vector<std::pair<id, id>> leaked;
        std::vector<std::pair<id, id>> leakedCancel;
        std::vector<AttackPlan> plans;
        auto leak = [&](const id& vaultId, const id& s) { leaked.push_back({ vaultId, s }); };

        auto commitCost = [&]() { return (sint64)(QPQV_COMMIT_FEE + t.getInfo().currentCommitDeposit); };

        auto ownerStep = [&](OwnerSim& o) {
            auto v = t.getVault(o.vaultId);
            if (o.phase == CLOSED || o.phase == COERCED || o.restoring) return;
            switch (o.phase)
            {
            case IDLE:
            {
                if (!t.chance(30)) return;
                if (t.chance(30))
                {
                    uint64 topUp = 1000 + t.r(1000000);
                    EXPECT_EQ(t.deposit(OWNER, o.vaultId, (sint64)(QPQV_DEPOSIT_FEE + topUp)), QPQV_SUCCESS);
                    o.deposited += topUp;
                    return;
                }
                o.pending = pre(o.vaultId, o.secret(o.idx), t.chance(80) ? OWNER_DEST : NULL_ID,
                                lockOf(o.secret(o.idx + 1)), t.r(v.vault.balance + 1000));
                id h = k12(&o.pending, sizeof(o.pending));
                EXPECT_EQ(t.commit(t.chance(50) ? OWNER : RELAYER, h, commitCost()), QPQV_SUCCESS);
                o.commitTick = system.tick;
                o.phase = COMMITTED;
                return;
            }
            case COMMITTED:
            {
                if (system.tick < o.commitTick + QPQV_MIN_COMMIT_AGE_TICKS) return;
                id h = k12(&o.pending, sizeof(o.pending));
                EXPECT_TRUE(t.getCommit(h).exists);          // wallet rule: confirm before revealing
                leak(o.vaultId, o.pending.secret);            // broadcast: attacker sees it either way
                if (o.drops < 3 && t.chance(25))
                {
                    droppedReveals++;                         // seen by attacker, never included
                    o.drops++;
                    return;
                }
                o.drops = 0;
                uint8 rc = t.reveal(t.chance(50) ? OWNER : RELAYER, o.pending);
                EXPECT_EQ(rc, QPQV_SUCCESS);
                if (rc == QPQV_SUCCESS) o.phase = CLAIM_OPEN;
                return;
            }
            case CLAIM_OPEN:
            {
                if (!v.hasClaim)
                {
                    // Someone (maybe the attacker) already finalized our claim.
                    EXPECT_EQ(v.vault.lock, lockOf(o.secret(o.idx + 1)));
                    o.idx++;
                    o.phase = IDLE;
                    return;
                }
                EXPECT_EQ(v.claim.destination, o.pending.destination);
                if (system.tick >= v.finalizeTick && t.chance(50))
                {
                    auto f = t.finalize(t.chance(50) ? OWNER : RELAYER, o.vaultId);
                    EXPECT_EQ(f.returnCode, QPQV_SUCCESS);
                    honestPayouts++;
                    o.idx++;
                    o.phase = IDLE;
                }
                return;
            }
            default:
                return;
            }
        };

        auto guardianStep = [&](OwnerSim& o) {
            if (!o.guarded || o.phase == CLOSED) return;
            auto v = t.getVault(o.vaultId);
            // Veto any claim the owner did not make.
            if (!o.restoring && v.hasClaim && v.claim.destination == ATTACKER_DEST)
            {
                auto c = t.cancel(GUARDIAN, o.vaultId, o.cancelSecret(o.gen));
                EXPECT_EQ(c.returnCode, QPQV_SUCCESS);
                leakedCancel.push_back({ o.vaultId, o.cancelSecret(o.gen) });
                guardianCancels++;
                // Owner abandons whatever it was doing with the old lock.
                o.restoring = true;
                o.restore = withGuardian(pre(o.vaultId, o.backupSecret(o.gen), NULL_ID, lockOf(o.secret(o.idx + 1)), 0),
                                         lockOf(o.cancelSecret(o.gen + 1)), lockOf(o.backupSecret(o.gen + 1)));
                EXPECT_EQ(t.commit(GUARDIAN, k12(&o.restore, sizeof(o.restore)), commitCost()), QPQV_SUCCESS);
                o.restoreCommitTick = system.tick;
                o.restoreRevealed = false;
                return;
            }
            if (o.restoring)
            {
                if (!o.restoreRevealed && system.tick >= o.restoreCommitTick + QPQV_MIN_COMMIT_AGE_TICKS)
                {
                    leak(o.vaultId, o.restore.secret);
                    EXPECT_EQ(t.reveal(GUARDIAN, o.restore), QPQV_SUCCESS);
                    o.restoreRevealed = true;
                    return;
                }
                if (o.restoreRevealed)
                {
                    if (!v.hasClaim)
                    {
                        // already finalized by someone else
                    }
                    else if (system.tick >= v.finalizeTick)
                    {
                        EXPECT_EQ(t.finalize(GUARDIAN, o.vaultId).returnCode, QPQV_SUCCESS);
                    }
                    else
                    {
                        EXPECT_EQ(v.claim.destination, NULL_ID);   // nobody displaced the guardian
                        return;
                    }
                    v = t.getVault(o.vaultId);
                    EXPECT_EQ(v.vault.lock, lockOf(o.secret(o.idx + 1)));
                    EXPECT_EQ(v.vault.cancelLock, lockOf(o.cancelSecret(o.gen + 1)));
                    o.idx++;
                    o.gen++;
                    o.restoring = false;
                    o.phase = IDLE;
                }
            }
        };

        auto attackerStep = [&]() {
            // Coercion on guarded vaults: owner hands over the current secret.
            for (auto& o : owners)
            {
                if (o.guarded && o.phase == IDLE && !o.restoring && t.chance(1))
                {
                    leak(o.vaultId, o.secret(o.idx));
                    o.phase = COERCED;
                    coercions++;
                }
            }
            // Build a claim from every leaked secret once.
            for (size_t i = 0; i < leaked.size(); i++)
            {
                if (!t.chance(60)) continue;
                AttackPlan a{};
                a.p = pre(leaked[i].first, leaked[i].second, ATTACKER_DEST, id(t.rng(), 1, 1, 1),
                          t.chance(50) ? 0xFFFFFFFFFFFFFFFFULL : t.r(3000000000ULL), t.chance(30) ? 20 : 0);
                if (t.chance(30)) a.p = withGuardian(a.p, NULL_ID, NULL_ID);
                if (t.commit(atk(), k12(&a.p, sizeof(a.p)), commitCost()) == QPQV_SUCCESS)
                {
                    a.commitTick = system.tick;
                    a.revealed = false;
                    plans.push_back(a);
                }
            }
            leaked.erase(std::remove_if(leaked.begin(), leaked.end(), [&](auto&) { return t.chance(50); }), leaked.end());
            // Reveal planned claims once old enough.
            for (auto& a : plans)
            {
                if (!a.revealed && system.tick >= a.commitTick + QPQV_MIN_COMMIT_AGE_TICKS && t.chance(70))
                {
                    if (t.reveal(atk(), a.p) == QPQV_SUCCESS) attackerClaimsOpened++;
                    a.revealed = true;
                }
            }
            // Replay published cancels, finalize anything, spam commits, garbage reveals.
            for (auto& c : leakedCancel)
            {
                if (t.chance(20)) t.cancel(atk(), c.first, c.second);
            }
            if (t.chance(30)) t.finalize(atk(), owners[t.r(owners.size())].vaultId);
            if (t.chance(20)) t.commit(quantum ? atk() : SPAMMER, id(t.rng(), t.rng(), 5, 5), commitCost());
            if (t.chance(10))
            {
                auto junk = pre(owners[t.r(owners.size())].vaultId, id(t.rng(), 2, 2, 2), ATTACKER_DEST, NULL_ID, 1);
                t.reveal(atk(), junk);
            }
        };

        for (uint64 step = 0; step < steps; step++)
        {
            t.ticks(1 + (uint32)t.r(40));
            for (auto& o : owners) ownerStep(o);
            attackerStep();
            for (auto& o : owners) guardianStep(o);
            if (step % 500 == 499) t.endEpoch();
            if (quantum)
            {
                // Forged plain transfers: skim the honest fee wallets now and then.
                if (t.chance(2))
                {
                    const id victim = forgeable[t.r(4)];
                    forgeTransfer(victim, QUANTUM_LOOT, getBalance(victim) / 100);
                    quantumThefts++;
                }
                // Forged vault-level calls with no secret: guesses, cancels, re-creating vaults.
                if (t.chance(10))
                {
                    auto& o = owners[t.r(owners.size())];
                    t.cancel(atk(), o.vaultId, id(t.rng(), 3, 3, 3));
                    t.create(atk(), o.vaultId, id(t.rng(), 4, 4, 4), QPQV_MIN_DELAY_TICKS, (sint64)QPQV_CREATE_FEE);
                    auto guess = pre(o.vaultId, id(t.rng(), 5, 5, 5), ATTACKER_DEST, NULL_ID, 1);
                    t.commit(atk(), k12(&guess, sizeof(guess)), commitCost());
                }
            }

            EXPECT_EQ(getBalance(ATTACKER_DEST), 0);
            t.checkBooks("adversarial step");
        }

        // Drain: attacker stops, owners finish and close every vault.
        for (uint64 guard = 0; guard < 5000; guard++)
        {
            bool busy = false;
            t.ticks(1);
            for (auto& o : owners)
            {
                if (o.phase == COERCED && !o.restoring)
                {
                    // Coerced vault whose attacker never opened a claim: guardian moves it pre-emptively.
                    auto v = t.getVault(o.vaultId);
                    if (!v.hasClaim || v.claim.destination != ATTACKER_DEST)
                    {
                        auto c = t.cancel(GUARDIAN, o.vaultId, o.cancelSecret(o.gen));
                        EXPECT_EQ(c.returnCode, QPQV_SUCCESS);
                        o.restoring = true;
                        o.restore = withGuardian(pre(o.vaultId, o.backupSecret(o.gen), NULL_ID, lockOf(o.secret(o.idx + 1)), 0),
                                                 lockOf(o.cancelSecret(o.gen + 1)), lockOf(o.backupSecret(o.gen + 1)));
                        t.commit(GUARDIAN, k12(&o.restore, sizeof(o.restore)), commitCost());
                        o.restoreCommitTick = system.tick;
                        o.restoreRevealed = false;
                    }
                }
                guardianStep(o);
                if (o.restoring || o.phase == COMMITTED || o.phase == CLAIM_OPEN || o.phase == COERCED)
                {
                    busy = true;
                    if (o.phase != COERCED && !o.restoring) ownerStep(o);
                    continue;
                }
                if (o.phase == IDLE)
                {
                    busy = true;
                    auto close = pre(o.vaultId, o.secret(o.idx), OWNER_DEST, NULL_ID, 0);
                    EXPECT_EQ(t.commit(OWNER, k12(&close, sizeof(close)), commitCost()), QPQV_SUCCESS);
                    t.ticks(QPQV_MIN_COMMIT_AGE_TICKS);
                    EXPECT_EQ(t.reveal(OWNER, close), QPQV_SUCCESS);
                    t.ticks(QPQV_MAX_DELAY_TICKS);
                    auto f = t.finalize(OWNER, o.vaultId);
                    EXPECT_EQ(f.returnCode, QPQV_SUCCESS);
                    EXPECT_TRUE(f.closed);
                    o.phase = CLOSED;
                }
            }
            t.checkBooks("drain");
            if (!busy) break;
        }

        uint64 totalDeposited = 0;
        for (auto& o : owners)
        {
            EXPECT_EQ(o.phase, CLOSED);
            EXPECT_FALSE(t.getVault(o.vaultId).exists);
            totalDeposited += o.deposited;
        }
        // Every QU the owners put in came back to them.
        EXPECT_EQ((uint64)getBalance(OWNER_DEST), totalDeposited);
        EXPECT_EQ(getBalance(ATTACKER_DEST), 0);
        EXPECT_EQ(t.state()->totalLocked, 0ULL);
    }

    printf("    %s totals: %llu honest payouts, %llu attacker claims opened (all vetoed or displaced),\n"
           "    %llu guardian cancels, %llu dropped reveals, %llu coercions, %llu forged wallet thefts\n",
           quantum ? "quantum adversarial" : "adversarial",
           (unsigned long long)honestPayouts, (unsigned long long)attackerClaimsOpened,
           (unsigned long long)guardianCancels, (unsigned long long)droppedReveals, (unsigned long long)coercions,
           (unsigned long long)quantumThefts);
    if (quantum) EXPECT_GE(quantumThefts, 1ULL);
}

TEST(ContractQPQVFuzz, FuzzAdversarial)
{
    runAdversarial(false);
}

TEST(ContractQPQVFuzz, FuzzAdversarialQuantum)
{
    runAdversarial(true);
}
