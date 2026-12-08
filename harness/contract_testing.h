// Minimal stand-in for qubic/core test/contract_testing.h + QPI, so QPQV.h and
// test/contract_qpqv.cpp compile and run on Linux without the Windows/UEFI core.
// Semantics mirrored: zeroed locals/outputs, invocation reward moved to the
// contract before the call, transfer/burn/dividends against a mock spectrum.
#pragma once
#include <cstdint>
#include <cstring>
#include <cstdio>
#include <map>
#include <memory>
#include <vector>
#include <functional>
#include <type_traits>
#include "k12.h"

typedef int8_t sint8; typedef uint8_t uint8; typedef int16_t sint16; typedef uint16_t uint16;
typedef int32_t sint32; typedef uint32_t uint32; typedef long long sint64; typedef unsigned long long uint64;
typedef bool bit;

struct alignas(32) id
{
    struct { uint64 _0, _1, _2, _3; } u64;
    id() { u64 = { 0, 0, 0, 0 }; }
    id(uint64 a, uint64 b, uint64 c, uint64 d) { u64 = { a, b, c, d }; }
    static id zero() { return id(); }
    bool operator==(const id& o) const { return !memcmp(this, &o, 32); }
    bool operator!=(const id& o) const { return !(*this == o); }
    bool operator<(const id& o) const { return memcmp(this, &o, 32) < 0; }
};
static_assert(sizeof(id) == 32);

#define NULL_ID id::zero()
constexpr sint64 NULL_INDEX = -1;
constexpr uint64 X_MULTIPLIER = 1;
constexpr uint64 NUMBER_OF_COMPUTORS = 676;
constexpr uint64 MAX_INPUT_SIZE = 1024;

namespace QPI
{
    namespace TransferType
    {
        constexpr uint8 standardTransaction = 0;
        constexpr uint8 procedureTransaction = 1;
        constexpr uint8 qpiTransfer = 2;
        constexpr uint8 qpiDistributeDividends = 3;
        constexpr uint8 revenueDonation = 4;
        constexpr uint8 ipoBidRefund = 5;
        constexpr uint8 procedureInvocationByOtherContract = 6;
    }
    struct PostIncomingTransfer_input
    {
        id sourceId;
        sint64 amount;
        uint8 type;
    };
    template <typename T> inline static constexpr T div(T a, T b) { return b ? (a / b) : T(0); }

    template <typename K, typename V, uint64 L>
    class HashMap
    {
        static_assert(L && !(L & (L - 1)), "capacity must be 2^N");
        std::vector<K> keys = std::vector<K>(L);
        std::vector<V> vals = std::vector<V>(L);
        std::vector<uint8> flag = std::vector<uint8>(L, 0); // 0 empty, 1 used, 2 removed
        uint64 pop = 0;
        static uint64 h(const K& k) { uint64 x; memcpy(&x, &k, 8); return x * 0x9E3779B97F4A7C15ULL; }
    public:
        uint64 population() const { return pop; }
        sint64 getElementIndex(const K& k) const
        {
            uint64 i = h(k) & (L - 1);
            for (uint64 n = 0; n < L; n++, i = (i + 1) & (L - 1))
            {
                if (flag[i] == 0) return NULL_INDEX;
                if (flag[i] == 1 && !memcmp(&keys[i], &k, sizeof(K))) return (sint64)i;
            }
            return NULL_INDEX;
        }
        bool contains(const K& k) const { return getElementIndex(k) != NULL_INDEX; }
        bool get(const K& k, V& v) const { sint64 i = getElementIndex(k); if (i < 0) return false; v = vals[i]; return true; }
        sint64 set(const K& k, const V& v)
        {
            sint64 e = getElementIndex(k);
            if (e >= 0) { vals[e] = v; return e; }
            if (pop >= L) return NULL_INDEX;
            uint64 i = h(k) & (L - 1);
            while (flag[i] == 1) i = (i + 1) & (L - 1);
            keys[i] = k; vals[i] = v; flag[i] = 1; pop++;
            return (sint64)i;
        }
        void removeByIndex(sint64 i) { if (i >= 0 && flag[i] == 1) { flag[i] = 2; pop--; } }
        sint64 removeByKey(const K& k) { sint64 i = getElementIndex(k); removeByIndex(i); return i; }
        void cleanupIfNeeded(uint64 = 50) {}
        bool isEmptySlot(sint64 i) const { return flag[i] != 1; }
        sint64 nextElementIndex(sint64 i) const
        {
            for (uint64 j = (uint64)(i + 1); j < L; j++) if (flag[j] == 1) return (sint64)j;
            return NULL_INDEX;
        }
        const K& key(sint64 i) const { return keys[i]; }
        const V& value(sint64 i) const { return vals[i]; }
    };
}
using namespace QPI;

// ---------------- mock spectrum / system ----------------
struct MockSystem { uint16 epoch = 0; uint32 tick = 0; };
inline MockSystem g_mockSystem;
#define system g_mockSystem
inline std::map<id, sint64> g_spectrum;

// Core keeps per-balance statistics in entityCategoryPopulations[48], indexed by the highest set
// bit of each balance (src/spectrum/spectrum.h). It is sized for MAX_SUPPLY (2*10^14 < 2^48), with
// no runtime check: a balance of 2^48 or more writes past the array. At 10^16 (index 53) that
// corrupts the spectrumDigests pointer and core's harness crashes when freeing it. The mock
// therefore fails any test whose balances go above MAX_SUPPLY.
constexpr sint64 MOCK_MAX_SUPPLY = 200000000000000LL;   // core: ISSUANCE_RATE * 200
inline int g_balanceLimitFailures = 0;
static inline void mockCheckBalance(const id& u, sint64 balance)
{
    if (balance > MOCK_MAX_SUPPLY)
    {
        if (g_balanceLimitFailures++ < 5)
            printf("  HARNESS ASSERT: balance %lld of (%llu,%llu,%llu,%llu) is above MAX_SUPPLY; core would write past entityCategoryPopulations\n",
                   (long long)balance, (unsigned long long)u.u64._0, (unsigned long long)u.u64._1,
                   (unsigned long long)u.u64._2, (unsigned long long)u.u64._3);
    }
}
inline std::vector<id> g_refusingDestinations;   // stands in for contracts that cannot receive (error, not built, destroyed)
inline sint64 g_dividendsPaid = 0;
static inline void increaseEnergy(const id& u, sint64 a) { g_spectrum[u] += a; mockCheckBalance(u, g_spectrum[u]); }
#define QPQV_MOCK_HARNESS 1
static inline void mockMoveEnergy(const id& from, const id& to, sint64 a)
{
    if (a > 0 && g_spectrum[from] >= a) { g_spectrum[from] -= a; g_spectrum[to] += a; mockCheckBalance(to, g_spectrum[to]); }
}
static inline long long getBalance(const id& u) { auto it = g_spectrum.find(u); return it == g_spectrum.end() ? 0 : it->second; }

// Contract ids are id(index, 0, 0, 0) with a small index, as in core.
static inline bool mockIsContractId(const id& x) { return x.u64._0 > 0 && x.u64._0 < 64 && !x.u64._1 && !x.u64._2 && !x.u64._3; }

struct QpiContext
{
    id self, inv; sint64 reward;
    bool inIncomingTransferCallback = false;
    sint64 invocationReward() const { return reward; }
    id invocator() const { return inv; }
    uint32 tick() const { return system.tick; }
    uint16 epoch() const { return system.epoch; }
    template <typename T> id K12(const T& d) const { id o; KangarooTwelve(&d, sizeof(T), &o, 32); return o; }
    sint64 transfer(const id& dest, sint64 amount) const
    {
        for (auto& r : g_refusingDestinations) if (r == dest) return -1;
        // Core: no transfers to contracts from inside POST_INCOMING_TRANSFER (prevents nested callbacks).
        if (inIncomingTransferCallback && mockIsContractId(dest)) return -1;
        if (amount < 0 || getBalance(self) < amount) return getBalance(self) - amount;
        g_spectrum[self] -= amount; g_spectrum[dest] += amount; mockCheckBalance(dest, g_spectrum[dest]); return g_spectrum[self];
    }
    sint64 burn(sint64 amount, uint32 = 0) const
    {
        if (amount < 0 || getBalance(self) < amount) return -1;
        g_spectrum[self] -= amount; return g_spectrum[self];
    }
    bool distributeDividends(sint64 perShare) const
    {
        sint64 t = perShare * (sint64)NUMBER_OF_COMPUTORS;
        if (perShare < 0 || getBalance(self) < t) return false;
        g_spectrum[self] -= t; g_dividendsPaid += t; return true;
    }
};
typedef QpiContext QpiContextFunctionCall;
typedef QpiContext QpiContextProcedureCall;

template <typename S>
struct StateHandle
{
    S* s;
    const S& get() const { return *s; }
    S& mut() const { return *s; }
};

struct ContractBase {};

using Handler = std::function<void(const QpiContext&, void* state, void* in, void* out)>;
inline std::map<uint16, Handler> g_procs, g_funcs;
inline std::map<int, Handler> g_sys; // 0 init, 1 end epoch

#define LOG_INFO(m) ((void)(m))
#define SELF_INDEX CONTRACT_INDEX
#define SELF id(CONTRACT_INDEX, 0, 0, 0)

#define QPQV_DEF_FN(name) \
    static void name(const QpiContext& qpi, const StateHandle<StateData>& state, name##_input& input, name##_output& output, name##_locals& locals)
#define PUBLIC_FUNCTION(name) struct name##_locals {}; QPQV_DEF_FN(name)
#define PUBLIC_FUNCTION_WITH_LOCALS(name) QPQV_DEF_FN(name)
#define PUBLIC_PROCEDURE(name) struct name##_locals {}; QPQV_DEF_FN(name)
#define PUBLIC_PROCEDURE_WITH_LOCALS(name) QPQV_DEF_FN(name)
#define PRIVATE_FUNCTION_WITH_LOCALS(name) QPQV_DEF_FN(name)
#define PRIVATE_PROCEDURE_WITH_LOCALS(name) QPQV_DEF_FN(name)

#define QPQV_ADAPT(name) \
    [](const QpiContext& qpi, void* st, void* in, void* out) { \
        auto loc = std::make_unique<name##_locals>(); memset((void*)loc.get(), 0, sizeof(name##_locals)); \
        StateHandle<StateData> h{ (StateData*)st }; \
        name(qpi, h, *(name##_input*)in, *(name##_output*)out, *loc); }

#define REGISTER_USER_FUNCTIONS_AND_PROCEDURES() static void registerAll()
#define REGISTER_USER_FUNCTION(name, n) \
    static_assert(sizeof(name##_input) <= MAX_INPUT_SIZE, #name " input too large"); g_funcs[n] = QPQV_ADAPT(name);
#define REGISTER_USER_PROCEDURE(name, n) \
    static_assert(sizeof(name##_input) <= MAX_INPUT_SIZE, #name " input too large"); g_procs[n] = QPQV_ADAPT(name);

struct NoData {};
#define INITIALIZE() struct INITIALIZE_locals {}; \
    static void init(const QpiContext& qpi, const StateHandle<StateData>& state, NoData& input, NoData& output, INITIALIZE_locals& locals)
#define POST_INCOMING_TRANSFER() \
    static void postIncomingTransfer(const QpiContext& qpi, const StateHandle<StateData>& state, PostIncomingTransfer_input& input)
#define END_EPOCH_WITH_LOCALS() \
    static void endEpoch(const QpiContext& qpi, const StateHandle<StateData>& state, NoData& input, NoData& output, END_EPOCH_locals& locals)

// ---------------- contract under test ----------------
#define QPQV_CONTRACT_INDEX 32
#define CONTRACT_INDEX QPQV_CONTRACT_INDEX
#include "contracts/QPQV.h"

// ---------------- ContractTesting stand-in ----------------
enum SystemProc { INITIALIZE, END_EPOCH };
#define INIT_CONTRACT(C) initContract()

inline std::vector<void*> contractStates(64, nullptr);

class ContractTesting
{
protected:
    std::unique_ptr<QPQV::StateData> st;
    static id cid() { return id(QPQV_CONTRACT_INDEX, 0, 0, 0); }
    void initEmptySpectrum() { g_spectrum.clear(); g_dividendsPaid = 0; g_refusingDestinations.clear(); }
    void initEmptyUniverse() {}
    void checkContractExecCleanup() {}
    void initContract()
    {
        st = std::make_unique<QPQV::StateData>();
        contractStates[QPQV_CONTRACT_INDEX] = st.get();
        g_procs.clear(); g_funcs.clear();
        QPQV::registerAll();
    }
    void callSystemProcedure(unsigned, SystemProc p, bool = true)
    {
        QpiContext q{ cid(), cid(), 0 };
        StateHandle<QPQV::StateData> h{ st.get() };
        NoData a, b;
        if (p == END_EPOCH) { auto loc = std::make_unique<QPQV::END_EPOCH_locals>(); memset((void*)loc.get(), 0, sizeof(*loc)); QPQV::endEpoch(q, h, a, b, *loc); }
        else { QPQV::INITIALIZE_locals l; QPQV::init(q, h, a, b, l); }
    }
    template <typename I, typename O>
    bool invokeUserProcedure(unsigned, uint16 n, const I& input, O& output, const id& user, sint64 amount, bool = true, bool = true)
    {
        memset((void*)&output, 0, sizeof(O));   // core zeroes output before checking the caller
        // Mirror core: an identity that is not in the spectrum, or cannot pay the
        // invocation reward, is ignored and the call is not executed at all.
        if (g_spectrum.find(user) == g_spectrum.end() || amount < 0 || getBalance(user) < amount) return false;
        g_spectrum[user] -= amount; g_spectrum[cid()] += amount; mockCheckBalance(cid(), g_spectrum[cid()]);
        I in = input;
        if (amount > 0)
        {
            // Core runs POST_INCOMING_TRANSFER for the invocation reward before the procedure.
            QpiContext cb{ cid(), cid(), 0, true };
            StateHandle<QPQV::StateData> h{ st.get() };
            PostIncomingTransfer_input pin{ user, amount, TransferType::procedureTransaction };
            QPQV::postIncomingTransfer(cb, h, pin);
        }
        QpiContext q{ cid(), user, amount };
        g_procs.at(n)(q, st.get(), &in, &output);
        return true;
    }
    template <typename I, typename O>
    void callFunction(unsigned, uint16 n, const I& input, O& output)
    {
        I in = input; memset((void*)&output, 0, sizeof(O));
        QpiContext q{ cid(), NULL_ID, 0 };
        g_funcs.at(n)(q, st.get(), &in, &output);
    }
};

// Placeholder construction epoch, as registered in patches/contract_def.patch.
constexpr uint16 QPQV_MOCK_CONSTRUCTION_EPOCH = 999;
inline int g_harnessAssertFailures = 0;

// Same name and meaning as core test/common_def.cpp: run the contract's incoming-transfer callback.
// Like core, it requires the contract to be constructed at the current epoch.
static inline void notifyContractOfIncomingTransfer(const id& source, const id& dest, long long amount, unsigned char type)
{
    if (amount <= 0 || !(dest == id(QPQV_CONTRACT_INDEX, 0, 0, 0))) return;
    if (system.epoch < QPQV_MOCK_CONSTRUCTION_EPOCH)
    {
        printf("  HARNESS ASSERT: notifyContractOfIncomingTransfer before construction epoch (epoch %u < %u)\n",
               (unsigned)system.epoch, (unsigned)QPQV_MOCK_CONSTRUCTION_EPOCH);
        g_harnessAssertFailures++;
        return;
    }
    QpiContext cb{ dest, dest, 0, true };
    StateHandle<QPQV::StateData> h{ (QPQV::StateData*)contractStates[QPQV_CONTRACT_INDEX] };
    PostIncomingTransfer_input pin{ source, amount, type };
    QPQV::postIncomingTransfer(cb, h, pin);
}

// ---------------- tiny gtest stand-in ----------------
inline int g_fail = 0, g_tests = 0;
inline std::vector<std::pair<const char*, void (*)()>>& testList() { static std::vector<std::pair<const char*, void (*)()>> v; return v; }
struct TestReg { TestReg(const char* n, void (*f)()) { testList().push_back({ n, f }); } };
#define TEST(S, N) static void S##_##N(); static TestReg S##_##N##_r(#S "." #N, S##_##N); static void S##_##N()
#define EXPECT_BASE(c, txt) do { if (!(c)) { g_fail++; printf("  FAIL %s:%d  %s\n", __FILE__, __LINE__, txt); } } while (0)
#define EXPECT_TRUE(c) EXPECT_BASE((c), #c)
#define EXPECT_FALSE(c) EXPECT_BASE(!(c), "!" #c)
#define EXPECT_EQ(a, b) EXPECT_BASE((a) == (b), #a " == " #b)
#define EXPECT_GE(a, b) EXPECT_BASE((a) >= (b), #a " >= " #b)
int main()
{
    for (auto& t : testList())
    {
        int before = g_fail + g_harnessAssertFailures + g_balanceLimitFailures; g_tests++;
        t.second();
        int after = g_fail + g_harnessAssertFailures + g_balanceLimitFailures;
        printf("%s %s\n", after == before ? "[  OK  ]" : "[ FAIL ]", t.first);
    }
    g_fail += g_harnessAssertFailures + g_balanceLimitFailures;
    printf("%d tests, %d failed checks\n", g_tests, g_fail);
    return g_fail ? 1 : 0;
}
