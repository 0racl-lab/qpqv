# QPQV: QU Post-Quantum Vault

A draft Qubic smart contract that keeps QU safe from:

- **quantum computers, or a classical break of 256-bit elliptic curves.** A withdrawal is unlocked by a secret checked with the K12 hash, not by a FourQ signature. Forging signatures gets an attacker nothing.
- **impulsive selling.** Every withdrawal waits through a cooling-off period that the owner chooses.
- **wrench attacks and stolen seeds.** An optional guardian can veto any withdrawal before it pays out.

> **Status: draft v3. Not audited.**
> Version 2 (commit `265daf2`) was run by PRIMEQUBIC through `qubic/contract-verify` and the official qubic/core GoogleTest harness (MSVC). The contract passed both checks. Their review found two bugs, both fixed in v3 (see [External review](#external-review-primequbic)). v3 itself has not yet been through their CI.
> Fees, delays and table sizes are placeholders for a computor vote.

---

## What is "Q-day"?

**Q-day** is the day someone has a computer that can break the public-key cryptography that blockchains use for signatures. Usually that means a quantum computer large enough to run **Shor's algorithm**, which turns a public key into its private key.

Three things make Q-day dangerous:

1. **It won't be announced.** Whoever gets there first has every reason to keep quiet and use it. You can't wait for the news before acting; you have to be protected *before* it happens.
2. **It hits everyone at once.** Signatures don't get weaker gradually. On Q-day every exposed public key becomes breakable at the same moment.
3. **On Qubic, every key is exposed.** A Qubic ID *is* the public key, so it's visible from day one. On Q-day an attacker can work out the private key of any address, including computor keys, and sign whatever they like.

**It might not need a quantum computer.** NSA's December 2026 advisory flags 256-bit elliptic curves, and some cryptographers read it as a hint at a *classical* weakness. For Qubic the outcome is the same either way, so this project treats "quantum computer" and "curve break" as one threat.

**What survives Q-day:**

- **Hash functions like K12.** A quantum computer only gives a small speed-up against them.
- **Your seed.** Your seed becomes your private key through K12, and that step can't be run backwards. An attacker who cracks your private key still doesn't learn your seed.

QPQV is built only on those two things, so it keeps working after Q-day. Moving QU into a vault has to happen **before** Q-day, because nobody will tell you when it has started.

---

## In plain English: how it works

Think of the vault as a **safe with a combination lock**, kept on the Qubic network.

1. **You put QU in the safe.** You also store a "fingerprint" of a secret combination. The fingerprint is a K12 hash, and nobody can work backwards from it to the combination, quantum computer or not.
2. **To take QU out, you first post a sealed envelope.** The envelope says "I'm going to open the safe and send X QU to Y" in sealed (hashed) form, so nobody can read it yet.
3. **A few seconds later, you open the envelope.** You reveal the combination along with what was in the envelope. The contract checks that the combination matches and that the envelope was posted first.
4. **Then there's a waiting period** of at least 3,000 ticks. If anyone else saw your combination and tries to use it, their envelope is **newer than yours**, and the oldest envelope always wins. So they lose. Two extra rules back this up:
   - **"First seen":** the contract notes the moment your combination first appears on chain, even in a reveal that failed. Envelopes posted after that moment can never be used.
   - **The minimum wait is longer than Qubic's queue for future transactions** (about 10 minutes, 2,666 ticks). So even if someone spots your reveal while it's still queued, it still lands in time to win.
5. **After the wait, anyone can press "pay out".** The QU goes where *your* envelope said. Each withdrawal also sets a brand-new combination for next time.

The **guardian** is a second key kept somewhere else: a phone in a drawer, a hardware wallet in a safe, or a trusted person. During the waiting period the guardian can say **"stop"**. That cancels the withdrawal and moves the safe onto the guardian's backup combination. If someone forces you to open the safe, steals your seed, or you panic-sell, the guardian stops it.

---

## In plain English: how wallets would adopt it

**For people using a wallet, almost nothing changes:**

- **No new backup.** The vault combinations are worked out from the seed you already have. A quantum attacker can work out your *signing key*, but not your *seed*, so the seed stays safe to use.
- The wallet shows a second balance, **"Quantum-safe vault"**, next to the normal balance.
- **"Move to vault"** is a single button.
- **"Withdraw from vault"** is also one button. Behind the scenes the wallet posts the sealed envelope, opens it a few seconds later, and pays out after the waiting period. You just see a countdown.
- **Optional: "Add a guardian".** The wallet shows a QR code or file for a second device to keep. That second device gets a **"Stop this withdrawal"** button and a notification whenever a withdrawal starts.

**For wallet developers, the work is small:**

1. **Work out combinations from the seed.** For example `secret_i = K12(subseed, "QPQV", vault number, i)`. The lock stored on chain is `K12(secret_i)`.
2. **Build the envelope.** It is a fixed 224-byte record, laid out exactly as in the comment at the top of `contracts/QPQV.h`. Hash it with K12 **on the device**. Never send the secret to a node to have it hashed.
3. **Send the transactions:** `Commit`, wait until it's confirmed, then `Reveal`, then after the delay `Finalize`. Any identity can pay the fees, so a relayer can do it for the user.
4. **Follow the safety rules** listed in the contract header. The important ones:
   - only reveal once the commit is confirmed,
   - send the reveal for the nearest possible tick, never far ahead,
   - never reuse a combination,
   - keep guardian secrets on a different seed from the owner's.
5. **Guardian app:** watch the vault with `GetVault`. If a claim appears that the owner didn't make, send `Cancel`.

**The one thing to be honest about:** the vault protects QU **while it is inside the vault**. Once QU is paid out to an ordinary Qubic address, that address is only as safe as FourQ. After Q-day, it's only safe once Qubic itself moves to post-quantum signatures. So until then, withdraw just before you spend, or keep value in vaults. The test `QuantumPayoutToPlainIdentityIsStillExposed` demonstrates exactly this.

---

## External review (PRIMEQUBIC)

On 7 December 2026, PRIMEQUBIC ran v2 (commit `265daf2`) through their CI against qubic/core (pinned commit `24a7042`, MSVC, like Qubic's own CI):

- **`qubic/contract-verify`:** QPQV.h passes.
- **Official GoogleTest harness:** all files compiled unchanged. 18 of 20 tests passed, including all three fuzzers, with the same numbers as the Linux runs.
- **The 2 failures were in my test helpers, not the contract.** Real core ignores calls from an identity that isn't in the spectrum, and the Linux mock didn't. The helpers also ignored the `false` that `invokeUserProcedure` returns, and an empty output reads as `QPQV_SUCCESS` (0), so an ignored call counted as a success.
  - **Fixed:** the mock now ignores those calls like core does, and the helpers return `QPQV_TEST_NOT_EXECUTED` (255) when a call wasn't executed.
  - The two affected tests were `finalize(ATTACKER…)` in HappyPath and `cancel(GUARDIAN…)` in the quantum test. Both now fund those identities first.

They also found **two contract bugs**, both reproduced in the official harness and here before fixing:

| Finding | What went wrong | Fix in v3 | Test |
|---|---|---|---|
| Payout to the contract itself | Destination = the QPQV contract: the vault was debited but the QU never left, so 2 billion QU were left unaccounted for | Paying to the contract itself now means "keep it in the vault" (nothing is paid, the lock still rotates). Closing a vault to the contract itself is refused | `PayoutToContractItselfKeepsBooksStraight` |
| Full claim table leaks a secret | An attacker could fill the 65,536-entry claim table with claims on its own vaults. The owner's reveal with the **correct** secret was then rejected *after* publishing it, so the attacker could use it later | Each vault now carries its own claim slot, so a vault can never be refused a claim. The separate claim table is gone | `FullClaimTableCannotLeakSecret` |

Their feasibility note (their bypass path #4) also pointed to a **third issue**, which I confirmed in the core source:

| Issue | What went wrong | Fix in v3 | Test |
|---|---|---|---|
| Reveals scheduled for future ticks | Core holds about 10 minutes of pending transactions (2,666 ticks at 225 ms per tick), so a reveal can be seen long before it lands. With the old 20-tick minimum delay, an attacker's claim could finish before the owner's reveal arrived | Minimum delay raised to **3,000 ticks**, longer than that queue | `EarlyBroadcastRevealCannotBeFrontRun` |

I also adopted their **"first seen" rule**: the first tick a correct secret for the current lock reaches the chain is recorded, *including in a failed reveal*. Only commits older than that tick can be used for that lock. This closes the whole class of "a failed reveal leaks the secret" bugs, not just the claim-table one. Test: `FailedRevealPublishesSecretButFirstSeenRuleBlocksAttacker`.

Thanks to PRIMEQUBIC for the CI runs and the review. Their own prototype, QSAFE, takes a different route (FourQ authorisation with protected exits); their feasibility note reaches the same conclusion as this project, that K12 commit-reveal is the only realistic post-quantum route inside a contract today.

---

## Tests run so far

Unless stated otherwise, the results below are for **v3**, run on Linux with the mock harness in `harness/`. The mock stands in for qubic/core's `ContractTesting` and QPI. The QPI API it mirrors was checked against the qubic/core sources from December 2026. It also follows core's rule that calls from identities not in the spectrum are ignored.

The official-harness results for v2 are in [External review](#external-review-primequbic).

### Unit tests: 21, all passing

| Test | What it proves |
|---|---|
| CommitHashMatchesOffChainK12 | The contract's commit hash equals a K12 hash computed independently off-chain, so wallets can compute it locally |
| HappyPathWithdrawAndRotate | Full commit → reveal → wait → finalize: the right amount is paid, the lock rotates, the deposit is refunded, and the old secret is now useless |
| AttackerWhoLearnsSecretFromRevealCannotWin | An attacker who copies the secret from the owner's reveal is rejected (first-seen rule) |
| OwnerOlderCommitDisplacesAttackerClaim | The owner's reveal was dropped and the attacker opened a claim first; the owner's older commit takes the claim back and the owner is paid |
| RejectionsAndRefunds | Bad fees, bad parameters, duplicates, missing vaults, missing commits and missing guardians are all rejected and refunded correctly |
| CloseVaultPaysEverything | Closing a vault pays out the full balance and removes the vault |
| CloseToNullDestinationRejected | "Close and pay nobody" is refused |
| RotationOnlyChangesLockAndDelay | Changing the combination without paying out works, and an out-of-range delay is clamped |
| GuardianCancelsCoercedWithdrawalAndRestoresOwner | Wrench / stolen-seed case: the guardian vetoes the claim, the attacker gets nothing, the leaked secret stops working, copying the cancel does nothing, and the guardian hands the vault back to the owner |
| GuardianCanVetoAttemptToRemoveGuardian | A coercer's attempt to remove the guardian can itself be vetoed |
| OwnerCanReplaceGuardianWhenUncontested | The owner can swap the guardian; a half-filled guardian change is ignored |
| PanicCancelWithoutOpenClaim | The guardian can move the vault to its backup lock pre-emptively |
| CommitDepositEscalatesAndForfeitsOnExpiry | Commit spam: the deposit doubles as the table fills, and expired spam forfeits its deposits |
| EndEpochPrunesCommitsAndSplitsFees | Epoch end prunes stale commits, burns 20% of fees and pays the rest as dividends |
| QuantumAttackerCanForgeAnyIdentityButNotOpenVault | **Simulated quantum attack:** the attacker drains a plain wallet, then signs as the owner and guardian and makes 50 guesses, all rejected. It then races the real owner's withdrawal *while signing as the owner* and still loses |
| QuantumPayoutToPlainIdentityIsStillExposed | Documents the limit: QU paid out to a plain address can be stolen by a quantum attacker |
| CommitDepositGoesBackToCommitterNotRevealer | The commit deposit is refunded to whoever committed, not whoever revealed |
| PayoutToContractItselfKeepsBooksStraight | *(review finding 1)* A payout to the contract itself stays in the vault and the books balance; closing a vault to the contract itself is refused |
| FullClaimTableCannotLeakSecret | *(review finding 2)* An attacker opens claims on every other vault slot (65,535 vaults); the owner's correct reveal still opens a claim |
| EarlyBroadcastRevealCannotBeFrontRun | A reveal seen 2,666 ticks before it lands: the attacker's claim opens first, but can't finish before the owner's older commit takes it back |
| FailedRevealPublishesSecretButFirstSeenRuleBlocksAttacker | A correct secret leaked by a failed reveal is useless to anyone who commits afterwards; the guardian then recovers the vault |

### Fuzz tests: 3, all passing

| Fuzzer | What it does | Checked after every step |
|---|---|---|
| FuzzRandomCalls | Random calls to every procedure with inputs drawn from meaningful and junk pools: known vault ids, secrets, locks, NULL, random ids, 0 / 1 / max amounts, wrong / exact / excess fees | Books balance (vault sum = totalLocked, deposit sum = totalCommitDeposits, contract balance = locked + fees + deposits); total QU supply is conserved; no negative balances; every procedure reached its success path |
| FuzzAdversarial | Four honest owners (two with guardians) run withdrawals by the wallet rules. The attacker learns **every** published secret, including reveals that were dropped and never included, and races, copies, spams, finalizes and cancels at random. Owners on guarded vaults are also coerced into handing over secrets | The attacker never receives a single QU; the books and total supply stay consistent; at the end every owner closes their vault and has received **every QU they deposited** |
| FuzzAdversarialQuantum | As above, plus the attacker can **forge any FourQ signature**. Every attacker transaction is sent *as* a random honest identity, it keeps stealing from plain wallets, and it makes forged secret-less calls (guessed reveals, cancels, re-creating vaults) | Same as above |

**How the quantum attack is simulated:** no test can run Shor's algorithm on a 256-bit curve. The tests simulate what that algorithm would *give* an attacker instead: the ability to sign as any identity and move any plain balance (`forgeTransfer`, and passing any identity as the caller). The one thing the attacker still can't do is invert K12, which is the only thing the vault relies on.

Fuzz campaigns run on v3. The fuzzers now move the clock up to 40 ticks per step because of the 3,000-tick minimum window, so each run completes fewer withdrawals than the v2 runs did:

| Run | Seeds × steps | Result |
|---|---|---|
| Default (`run_tests.sh`) | 20 × 4,000 per fuzzer | 0 failures. Adversarial: 1,687 honest payouts, 76 attacker claims opened (all vetoed or displaced), 43 guardian cancels, 559 dropped reveals, 46 coercions. Quantum: 1,721 payouts, 96 attacker claims, 60 cancels, 37 coercions, 1,662 forged wallet thefts |
| Deep | 100 × 4,000 per fuzzer | 0 failures. Adversarial: 8,715 honest payouts, 440 attacker claims, 280 guardian cancels, 2,959 dropped reveals, 224 coercions. Quantum: 8,732 payouts, 432 attacker claims, 284 cancels, 194 coercions, 8,070 forged wallet thefts. Random calls: about 356,000 calls |

For v2, the default run gave 5,993 honest payouts and the deep run 31,276, with 0 failures. PRIMEQUBIC reproduced the same v2 fuzz numbers in the official harness.

### Mutation testing: 42 / 42 caught

`tools/mutate.py` disables or weakens one safeguard at a time and reruns every test. A safeguard counts as covered only if some test fails without it. All 42 mutations were caught:

- **Oldest commit wins:** rule flipped; rule removed.
- **First seen (new in v3):**
  - rule not enforced
  - not saved when the reveal fails
  - not reset after finalize
  - not reset after cancel
- **Minimum delay (new in v3):** lowered below the pending-transaction horizon.
- **Reveal:**
  - secret not checked
  - commit not required
  - commit age not checked
  - commit not consumed
  - close-to-nobody allowed
  - close-to-contract allowed
  - window re-anchored on takeover
  - fee not booked
  - open-claim count not raised
  - deposit not refunded
  - deposit refunded to the wrong party
- **Finalize:**
  - wait not enforced
  - payout to the contract itself
  - payout not capped at the balance
  - lock not rotated
  - claim not cleared
  - totalLocked not reduced
  - open-claim count not lowered
  - delay not clamped
  - half-set guardian accepted
  - guardian change ignored
- **Cancel:**
  - secret not checked
  - works without a guardian
  - claim kept
  - lock not moved to backup
  - guardian not disarmed
- **Create:**
  - existing vault overwritten
  - half-set guardian accepted
  - minimum delay not enforced
- **Commit:**
  - deposit not escalated
  - deposit not charged
  - duplicate hash overwrites
- **Epoch end:** expired deposits not forfeited; expired commits not pruned.
- **Deposit:** fee not booked.

Mutation testing has found two test gaps so far, both now covered:

- **v2:** refunding the deposit to the revealer instead of the committer went unnoticed. `CommitDepositGoesBackToCommitterNotRevealer` was added.
- **v3:** after the delay increase, three rejection tests still used a delay that is now invalid on its own, so "half-set guardian accepted" went unnoticed. The tests now use valid delays.

### Other checks

- **Banned-token scan:** none of the tokens that Qubic forbids in contract code (as listed in qpi.h) appear in `contracts/QPQV.h`.
- **Input sizes:** every procedure input fits under Qubic's 1,024-byte limit. The harness checks this at compile time.
- **State size:** v3's tables hold about 29 MB (65,536 vaults at 352 bytes each including the key, plus 65,536 commits at 96 bytes). v2 held about 80 MB. This matters because every tick that changes a contract's state pays for hashing the whole state.
- **Envelope layout:** the commit record is exactly 224 bytes with no hidden padding (checked at compile time). The tests found and fixed an earlier padding bug, where the record had grown from 152 to 160 bytes.
- **K12:** the harness's K12 matches pycryptodome on the empty-input test vector and on a 152-byte message.

### Not run yet

- **v3** in the official qubic/core harness and `qubic/contract-verify`. v2 passed both in PRIMEQUBIC's CI, and they offered to run later commits.
- An audit, and an independent cryptographic review.

---

## Run the tests

```
./scripts/run_tests.sh                                       # unit + fuzz (about 30 s)
QPQV_FUZZ_SEEDS=100 ./scripts/run_tests.sh                   # deeper fuzz (about 1.5 min)
./scripts/run_mutations.sh                                   # mutation testing
```

Requirements: `g++` with C++20 support, and `python3` for the mutation script.

To run inside qubic/core instead: copy `contracts/QPQV.h` to `src/contracts/`, copy the `test/` files to `test/`, and apply both patches in `patches/`.

## Repo layout

```
contracts/QPQV.h               the contract, with the full spec in its header comment
test/contract_qpqv.cpp         unit tests (written for the qubic/core harness API)
test/contract_qpqv_fuzz.cpp    fuzz tests
test/qpqv_test_helpers.h       shared fixture
harness/                       Linux mock of the qubic/core test harness + QPI, portable K12
tools/mutate.py                mutation testing
patches/                       contract_def.h registration and test CMake patch for qubic/core
scripts/                       run_tests.sh, run_mutations.sh
```

## Procedures and functions

| Kind | ID | Name | Invocation reward |
|---|---|---|---|
| Procedure | 1 | CreateVault(vaultId, lock, cancelLock, backupLock, delayTicks) | CREATE_FEE + deposit |
| Procedure | 2 | Deposit(vaultId) | DEPOSIT_FEE + amount |
| Procedure | 3 | Commit(commitHash) | COMMIT_FEE + current deposit (the deposit is refunded on reveal) |
| Procedure | 4 | Reveal(vaultId, secret, destination, nextLock, nextCancelLock, nextBackupLock, amount, newDelayTicks, guardianAction) | REVEAL_FEE |
| Procedure | 5 | Finalize(vaultId) | 0 (anyone can call it) |
| Procedure | 6 | Cancel(vaultId, cancelSecret) | CANCEL_FEE |
| Function | 1 | GetVault(vaultId) | |
| Function | 2 | GetCommit(commitHash) | |
| Function | 3 | ComputeCommitHash(preimage) | Test vectors only; it sends the secret to the node |
| Function | 4 | GetInfo() | |

Excess invocation reward is refunded.

## Limits: what this contract cannot protect against

These are mostly drawn from PRIMEQUBIC's list of bypass paths:

| Limit | Why |
|---|---|
| Changes to the contract itself | Qubic contracts can be patched by the developers, and changed or moved to a `RESET`/`MIGRATE` state by a computor vote (451 votes). The code that guards the funds is only as trustworthy as that process. |
| Qubic's consensus breaking | Computors sign ticks and votes with FourQ. If those signatures can be forged, the whole network is compromised, contract state included. |
| The official post-quantum migration | It is not yet known how Qubic will migrate, or what happens to QU held by contracts. Questions for the core team: will contract-held QU be migrated, and how? Will the QPI get a post-quantum signature check? Will the 1,024-byte transaction limit change? |
| Long, total censorship | If hostile tick leaders keep the owner's reveal out of the chain for the whole window, and a quantum attacker has the owner's FourQ identity, the guardian is the remaining defence. |
| An empty contract fee reserve | The contract goes dormant (it is not emptied) until someone tops up the reserve. QPQV burns 20% of its fees into the reserve each epoch, and anyone can add more. |
| Payouts to ordinary addresses | Once QU leaves the vault, it is only as safe as FourQ. |
| Wallet mistakes | A wallet that reveals without a confirmed commit, or builds a close-to-nobody request, gets its own vault stuck until the guardian recovers it. The first-seen rule stops an attacker using that leaked secret. |

So the protection has a precise scope: the period when individual FourQ keys can be broken but the network has not yet migrated. It does not replace the official migration.

## Bigger picture

This contract is the part that can ship **now**. Protecting *every* wallet, and the computors' own keys, needs a Qubic protocol upgrade:

- add post-quantum signatures,
- set a cut-off after which FourQ-only spends are refused,
- add a rescue path that proves knowledge of the seed (the same commit-reveal idea this contract already proves out).
