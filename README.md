# QPQV: QU Post-Quantum Vault

A draft Qubic smart contract **designed** to keep QU safe from:

- **quantum computers, or a classical break of 256-bit elliptic curves.** A withdrawal is unlocked by a secret checked with the K12 hash, not by a FourQ signature. Forging signatures gets an attacker nothing.
- **impulsive selling.** Every withdrawal waits through a cooling-off period that the owner chooses.
- **wrench attacks and stolen wallet secrets.** An optional guardian can veto any withdrawal before it pays out.

> Using K12 does not by itself make an authorisation protocol secure. This project does **not** claim to be "quantum-safe": the protocol still needs its own analysis and an independent cryptographic review.

> **Status: draft v3.3. Not audited.**
> Version 2 (commit `265daf2`) was run by PRIMEQUBIC through `qubic/contract-verify` and the official qubic/core GoogleTest harness (MSVC). The contract passed both checks. Their review found contract defects, which are fixed in v3 and v3.1 (see [External review](#external-review-primequbic)). v3.2 then passed `contract-verify` and 29 of 31 tests in the official harness; the 2 failures were in the test setup and are fixed in v3.3. v3.3 (`9d6c9ea`) passed `contract-verify` and 33 of 34 tests in the official harness; one test crashed there. With the test-only changes in `e501e39` (contract unchanged), **all 36 tests pass in the official harness** (run 47963472900), along with PRIMEQUBIC's own F1, F2 and F9 checks (see [Official-harness crash (resolved)](#official-harness-crash-resolved)).
> Fees, delays and table sizes are placeholders for a computor vote.

---

## What is "Q-day"?

**Q-day** is the day someone has a computer that can break the public-key cryptography that blockchains use for signatures. Usually that means a quantum computer large enough to run **Shor's algorithm**, which turns a public key into its private key.

Three things make Q-day dangerous:

1. **It won't be announced.** Whoever gets there first has every reason to keep quiet and use it. You can't wait for the news before acting; you have to be protected *before* it happens.
2. **It hits everyone at once.** Signatures don't get weaker gradually. On Q-day every exposed public key becomes breakable at the same moment.
3. **On Qubic, every key is exposed.** A Qubic ID *is* the public key, so it's visible from day one. On Q-day an attacker can work out the private key of any address, including computor keys, and sign whatever they like.

**It might not need a quantum computer.** On 1–2 December 2026, NSA told National Security System operators to "immediately accelerate" their move to post-quantum cryptography ([press release](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/); advisory PP-26-4956, [*Immediate Actions to Push Toward Post-Quantum*](https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF)). The advisory's inventory step flags elliptic curves other than P-384 and P-521, which takes in 256-bit curves like FourQ. Some cryptographers, Filippo Valsorda among them, read this as a hint that 256-bit curves may be weaker than believed even without a quantum computer ([Network World](https://www.networkworld.com/article/4256431/nsa-urges-immediate-post-quantum-shift-after-ai-labs-report-cryptography-breakthroughs-2.html)). Neither NSA document says any curve has been broken. For Qubic the outcome would be the same either way, so this project treats "quantum computer" and "curve break" as one threat.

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
5. **After the wait, anyone with a Qubic balance can press "pay out".** The QU goes where *your* envelope said. Each withdrawal also sets a brand-new combination for next time.

**Sent QU to the contract's address by mistake?** A plain transfer to the contract address doesn't go into any vault, but it isn't lost either: the contract sends it straight back to the sender, as Qubic's QX contract does. To put QU in a vault, use **Move to vault** (the `Deposit` or `CreateVault` procedure). QU that another *contract* sends without calling a procedure can't be returned (Qubic forbids that), so they go to the fee pool, and the books stay exact either way.

The **guardian** is a second key kept somewhere else: a phone in a drawer, a hardware wallet in a safe, or a trusted person. During the waiting period the guardian can say **"stop"**. That cancels the withdrawal and moves the safe onto the guardian's backup combination. If someone forces you to open the safe, steals your seed, or you panic-sell, the guardian stops it.

---

## In plain English: how wallets would adopt it

**For people using a wallet, almost nothing changes:**

- **Where the combinations come from is a wallet choice:**
  - **From the seed you already have.** Convenient, with no new backup. A quantum attacker can work out your *signing key* but not your *seed*. But if the seed itself is stolen, guessed or badly generated, every combination derived from it is exposed too. In that case only a guardian protects you.
  - **From a separate security secret (recommended).** A second backup, but independent of your everyday wallet. Use a documented derivation with a separate domain per vault and per use. PRIMEQUBIC's design takes this route.
- The wallet shows a second balance, **"Quantum-safe vault"**, next to the normal balance.
- **"Move to vault"** is a single button.
- **"Withdraw from vault"** is also one button. Behind the scenes the wallet posts the sealed envelope, opens it a few seconds later, and pays out after the waiting period. You just see a countdown.
- **Optional: "Add a guardian".** The wallet shows a QR code or file for a second device to keep. That second device gets a **"Stop this withdrawal"** button and a notification whenever a withdrawal starts.

**For wallet developers, the work is small:**

1. **Work out combinations from the seed.** For example `secret_i = K12(subseed, "QPQV", vault number, i)`. The lock stored on chain is `K12(secret_i)`.
2. **Build the envelope.** It is a fixed 224-byte record, laid out exactly as in the comment at the top of `contracts/QPQV.h`. Hash it with K12 **on the device**. Never send the secret to a node to have it hashed.
3. **Send the transactions:** `Commit`, wait until it's confirmed, then `Reveal`, then after the delay `Finalize`. Any identity **with a balance** can send them (core ignores identities that aren't in the spectrum), so a relayer can do it for the user.
   - **Check the commit before revealing** with `GetCommit(commitHash, vaultId)`. A commit that was revealed too early moves out of the shared table into the vault's pin slot, and passing the vault ID finds it there.
   - **Keep the reveal alive until it lands.** A reveal that is broadcast but never executed shows the secret off-chain, where the first-seen rule can't record it. If it's dropped, rebroadcast it within the window. A watchtower service holding the reveal payload can do this for an offline user. Without a guardian, an owner who never rebroadcasts can lose the vault (test `LimitDroppedRevealNeverRebroadcastLosesWithoutGuardian`).
4. **Follow the safety rules** listed in the contract header. The important ones:
   - only reveal once the commit is confirmed,
   - send the reveal for the nearest possible tick, never far ahead,
   - never reuse a combination,
   - keep guardian secrets on a different seed from the owner's.
5. **Guardian app:** watch the vault with `GetVault`. If a claim appears that the owner didn't make, send `Cancel`.

**The one thing to be honest about:** the vault protects QU **while it is inside the vault**. Once QU is paid out to an ordinary Qubic address, that address is only as safe as FourQ. After Q-day, it's only safe once Qubic itself moves to post-quantum signatures. So until then, withdraw just before you spend, or keep value in vaults. The test `QuantumPayoutToPlainIdentityIsStillExposed` demonstrates exactly this.

---

## External review (PRIMEQUBIC)

On 7 December 2026, PRIMEQUBIC reviewed v2 (commit `265daf2`). They ran it through their own CI against qubic/core (pinned commit `24a7042`, MSVC, like Qubic's own CI) and on macOS:

| Check | Result |
|---|---|
| The 20 unit and fuzz tests, macOS arm64 (Apple clang 17), Linux mock | 20 / 20 |
| The 33 mutations, same setup | 33 / 33 caught |
| `qubic/contract-verify` on QPQV.h | passes |
| The tests in the official qubic/core GoogleTest harness (MSVC) | 18 / 20. All files compiled unchanged, and the fuzzers gave the same numbers as on Linux. The 2 failures came from the test helpers (F0) |

Their findings, and what changed:

| # | Finding | Status | Test |
|---|---|---|---|
| F0 | The test helpers counted calls that real core ignores (callers not in the spectrum) as successes, because they ignored the `false` returned by `invokeUserProcedure` and an empty output reads as `QPQV_SUCCESS` (0). In the v3.2 run, two more tests failed for a related setup reason: the fixture didn't set the epoch, and core's `notifyContractOfIncomingTransfer` asserts that the contract is already constructed (QPQV is registered with placeholder epoch 999) | **Fixed.** The mock ignores those calls like core does; the helpers return `QPQV_TEST_NOT_EXECUTED` (255); the affected tests fund their callers. From v3.3 the fixture runs at QPQV's construction epoch, as core's own tests do, and the mock asserts the same rule | (all tests) |
| F1 | `Finalize` ignored the result of `qpi.transfer`. A payout to the QPQV contract itself left 2 billion QU unaccounted for. Core also refuses transfers to a contract that is in an error state, not yet built, or destroyed | **Fixed (v3, v3.1).** Every payout's transfer result is checked: a refused transfer leaves the vault balance and the claim untouched, so `Finalize` can be retried. A payout to the contract itself means "keep it in the vault". A refused deposit refund is booked to the fee pool. Payouts to *other* contracts stay allowed. Paying another **vault** by name isn't supported yet | `PayoutToContractItselfKeepsBooksStraight`, `RefusedPayoutLeavesVaultAndClaimUntouched`, `RefusedDepositRefundKeepsBooksStraight` |
| F2 | Capacity exhaustion, then commit expiry: a theft path on vaults without a guardian (details below, published with PRIMEQUBIC's agreement) | **Fixed (v3, v3.1); their acceptance test passes in their CI on v3.2.** Each vault carries its own claim slot, so there is no shared claim table to exhaust. The first-seen rule records a correct secret even when its reveal fails. A commit revealed too early is pinned, so it is never pruned. The test follows their acceptance bar: the attacker can't receive the funds *and* the owner can still recover them | `FullClaimTableCannotLeakSecret`, `ReviewF2AcceptanceAttackerCannotStealOwnerStillRecovers`, `FailedRevealPublishesSecretButFirstSeenRuleBlocksAttacker` |
| F3 | The 20-tick minimum window was too short. Also, core holds about 10 minutes of pending transactions (2,666 ticks at 225 ms per tick), so a reveal can be seen long before it lands | **Changed (v3):** the minimum window is now 3,000 ticks. **Still open:** as they note, a long window isn't a proof. It still needs checking for same-tick commit ordering, commit expiry and fee-reserve interruptions during the window | `EarlyBroadcastRevealCannotBeFrontRun` |
| F4 | The commit deposit can reach 128 M QU: spam can't steal, but it can price out an honest user | **Documented:** see [Costs](#costs-what-is-spent-and-what-comes-back). The cap is a parameter for the vote | — |
| F5 | State size | **Reduced (v3):** about 29 MB, down from about 80 MB | — |
| F6 | At an empty execution-fee reserve, procedures stop, including `Cancel` | **Documented** in Limits. Funds aren't lost, and anyone can refill the reserve through QUtil `BurnQubicForContract` | — |
| F7 | Unsourced NSA claim | **Fixed:** the Q-day section now links the NSA press release, the advisory PDF and the reporting on Valsorda's reading | — |
| F8 | `Cancel` lets the guardian withdraw everything later, which gives a third party decision power over the funds | **Documented** in [Guardian powers](#guardian-powers). The design is open | — |
| F9 | Reported privately on v3.2; details are left out here until PRIMEQUBIC agrees to publish them. It could block commits for everyone (a freeze, not a theft) | **Fixed (v3.3).** A commit revealed too early is no longer pinned inside the shared commit table. It moves into a pin slot inside its own vault: one per vault, the oldest commit wins, and it's released (deposit returned) when the lock changes. `GetCommit` takes an optional vault ID so wallets can see a pinned commit. Acceptance as they set it: the table can't be filled for good, every owner can still commit and withdraw, and the F2 acceptance test still passes | `ReviewF9PinnedCommitsCannotFillCommitTable`, `PinSlotKeepsOldestCommitAndIsReleasedOnLockChange`, `CancelReleasesPin` |
| F9 residual | Before expiry, an attacker can still fill the shared commit table **temporarily**, for up to `QPQV_COMMIT_EXPIRY_TICKS` (400,000 ticks). During that time nobody can commit, so nobody can withdraw. Not a theft: a costly, temporary freeze, at about 2.09 trillion QU of forfeited deposits per round | **Documented** in Limits. Table size, expiry and the deposit curve are parameters for the vote | — |
| F10 | The vault table is shared and capped at 65,536 × `X_MULTIPLIER`. Filling it costs about 65.5 billion QU in creation fees, and then nobody can create a new vault | **Documented** in Limits. Existing vaults aren't affected. Table size and creation fee are parameters for the vote | — |

**F2 in detail** (reproduced by PRIMEQUBIC in both harnesses on `265daf2`). The attacker filled all 65,536 slots of the old shared claim table with claims on his own guarded vaults, at the maximum delay, so he could free a slot at any moment with `Cancel`. Then:

1. The owner commits at t0. The owner's reveal is refused for capacity, but the secret is now public.
2. The attacker commits a different action, with his own destination, at t0 + 4.
3. At t0 + 400,002, `END_EPOCH` prunes the owner's commit (aged 400,002) but keeps the attacker's (aged 399,998).
4. The attacker frees a slot and reveals. The owner's reveal now returns `COMMIT_NOT_FOUND`, and a fresh commit returns `OLDER_CLAIM_EXISTS`.
5. After the window, **the attacker is paid 5,000,000,000 QU**.

Measured cost: 66,846,720,000 QU in fees that never come back (vault creations plus commit and reveal fees), plus temporarily locked deposits. A vault with a guardian could still have been saved with `Cancel`.

v3 removed the shared claim table (each vault holds its own claim) and added the first-seen rule. v3.1 pinned a too-early commit so it couldn't be pruned. v3.3 moved that pin into the vault itself (F9).

Their wider points, which this project agrees with:

- K12 commit-reveal is a compact path compatible with what a Qubic contract has (`qpi.K12`, plus `qpi.signatureValidity` for SchnorrQ, and a 1,024-byte input cap). It doesn't rule out every other architecture.
- Using K12 doesn't validate a protocol built on it.
- QPQV's oldest-commit challenge and QSAFE's maturity delay have **not** been shown to give equivalent guarantees under censorship, capacity exhaustion and commit expiry. A written comparison is planned with them.
- On the announced Qubic post-quantum migration (reportedly mandatory, with non-migrated assets burned), neither project has an official written source yet.

Thanks to PRIMEQUBIC for the CI runs, the findings and the acceptance criteria. Their prototype, QSAFE v0.1, takes a different route: FourQ authorisation with a delayed, cancellable withdrawal and protected exits. They state that it is **not** post-quantum.

---

## Tests run so far

Unless stated otherwise, the results below are for **v3**, run on Linux with the mock harness in `harness/`. The mock stands in for qubic/core's `ContractTesting` and QPI. The QPI API it mirrors was checked against the qubic/core sources from December 2026. It also follows core's rule that calls from identities not in the spectrum are ignored.

The official-harness results for v2 are in [External review](#external-review-primequbic).

### Unit tests: 33, all passing in the mock and in the official harness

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
| RefusedPayoutLeavesVaultAndClaimUntouched | *(review F1)* A payout to a contract that can't receive is refused without moving anything; once it can receive, the same claim pays out |
| ReviewF2AcceptanceAttackerCannotStealOwnerStillRecovers | *(review F2)* The owner's secret leaks in a reveal sent too early, the attacker commits, and an epoch past commit expiry runs. The attacker gets nothing and the owner still withdraws |
| LimitDroppedRevealNeverRebroadcastLosesWithoutGuardian | Documents a limit rather than a fixed bug: a dropped, never-rebroadcast reveal loses the vault without a guardian; with a guardian, the guardian cancels |
| RefusedDepositRefundKeepsBooksStraight | A commit deposit that can't be refunded (the committer is a contract that can't receive) stays accounted for |
| PlainTransferByMistakeIsSentBack | QU sent straight to the contract address come back to the sender in full; no vault is touched |
| UnsolicitedQuFromContractsAreBookedNotLost | QU from another contract (a transfer, a donation, or a plain transfer that can't be returned) go to the fee pool; the books stay exact |
| ProcedureRewardsAreNotCountedTwice | Invocation rewards, which also pass through the incoming-transfer callback, are booked once, by the procedure |
| ReviewF9PinnedCommitsCannotFillCommitTable | *(review F9)* After an attempt to fill the commit table with pinned commits, the table has room again after expiry, and an owner still commits and withdraws. Prints flushed step markers. Crashed in the official harness at `9d6c9ea`; passes from `e501e39` (see below) |
| DiagGetVaultOnPinnedVaultAfterEndEpochSmall | *(diagnostic)* The same steps with 3 commits instead of 65,536: shows whether scale matters for the crash |
| DiagGetVaultOnPinnedVaultWithoutEndEpoch | *(diagnostic)* The full-size attack without `END_EPOCH`: shows whether `END_EPOCH` on a full table matters |
| PinSlotKeepsOldestCommitAndIsReleasedOnLockChange | The oldest too-early commit keeps the vault's pin slot (a displaced one gets its deposit back), a pinned commit can still be used, and an unused pin is released, with its deposit, when the lock changes |
| CancelReleasesPin | A guardian `Cancel` releases the pin and returns its deposit |

### Fuzz tests: 3, all passing

| Fuzzer | What it does | Checked after every step |
|---|---|---|
| FuzzRandomCalls | Random calls to every procedure with inputs drawn from meaningful and junk pools: known vault ids, secrets, locks, NULL, random ids, 0 / 1 / max amounts, wrong / exact / excess fees | Books balance (vault sum = totalLocked, deposit sum = totalCommitDeposits, contract balance = locked + fees + deposits); total QU supply is conserved; no negative balances; every procedure reached its success path |
| FuzzAdversarial | Four honest owners (two with guardians) run withdrawals by the wallet rules. The attacker learns **every** published secret, including reveals that were dropped and never included, and races, copies, spams, finalizes and cancels at random. Owners on guarded vaults are also coerced into handing over secrets | The attacker never receives a single QU; the books and total supply stay consistent; at the end every owner closes their vault and has received **every QU they deposited** |
| FuzzAdversarialQuantum | As above, plus the attacker can **forge any FourQ signature**. Every attacker transaction is sent *as* a random honest identity, it keeps stealing from plain wallets, and it makes forged secret-less calls (guessed reveals, cancels, re-creating vaults) | Same as above |

**How the quantum attack is simulated:** no test can run Shor's algorithm on a 256-bit curve. The tests simulate what that algorithm would *give* an attacker instead: the ability to sign as any identity and move any plain balance (`forgeTransfer`, and passing any identity as the caller). The one thing the attacker still can't do is invert K12, which is the only thing the vault relies on.

Fuzz campaigns, run on v3 and repeated on v3.1, v3.2 and v3.3 with identical results. The fuzzers are deterministic, and the later versions add no path they reach. From v3.2 the mock also runs the incoming-transfer callback on every procedure call, as core does. The fuzzers now move the clock up to 40 ticks per step because of the 3,000-tick minimum window, so each run completes fewer withdrawals than the v2 runs did:

| Run | Seeds × steps | Result |
|---|---|---|
| Default (`run_tests.sh`) | 20 × 4,000 per fuzzer | 0 failures. Adversarial: 1,687 honest payouts, 76 attacker claims opened (all vetoed or displaced), 43 guardian cancels, 559 dropped reveals, 46 coercions. Quantum: 1,721 payouts, 96 attacker claims, 60 cancels, 37 coercions, 1,662 forged wallet thefts |
| Deep | 100 × 4,000 per fuzzer | 0 failures. Adversarial: 8,715 honest payouts, 440 attacker claims, 280 guardian cancels, 2,959 dropped reveals, 224 coercions. Quantum: 8,732 payouts, 432 attacker claims, 284 cancels, 194 coercions, 8,070 forged wallet thefts. Random calls: about 356,000 calls |

For v2, the default run gave 5,993 honest payouts and the deep run 31,276, with 0 failures. PRIMEQUBIC reproduced the same v2 fuzz numbers in the official harness.

### Mutation testing: 55 / 55 caught

`tools/mutate.py` disables or weakens one safeguard at a time and reruns every test. A safeguard counts as covered only if some test fails without it. All 55 mutations were caught:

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
- **New in v3.1:**
  - payout transfer result ignored
  - refused deposit refund not booked
- **Pin slot (v3.3, replacing the v3.1 pin mutations):**
  - too-early commit not pinned
  - pin left in the shared table too
  - younger commit takes the slot
  - displaced pin's deposit not returned
  - pin not looked up on reveal
  - pin not cleared when used
  - pin not released on finalize
  - pin not released on cancel
- **New in v3.2:**
  - procedure rewards booked again by the callback
  - mistaken plain transfer not returned
  - unsolicited QU not booked

Mutation testing has found three test gaps so far, all now covered:

- **v2:** refunding the deposit to the revealer instead of the committer went unnoticed. `CommitDepositGoesBackToCommitterNotRevealer` was added.
- **v3:** after the delay increase, three rejection tests still used a delay that is now invalid on its own, so "half-set guardian accepted" went unnoticed. The tests now use valid delays.
- **v3.3:** nothing tested that a guardian `Cancel` releases a pin. `CancelReleasesPin` was added.

### Other checks

- **Banned-token scan:** none of the tokens that Qubic forbids in contract code (as listed in qpi.h) appear in `contracts/QPQV.h`.
- **Input sizes:** every procedure input fits under Qubic's 1,024-byte limit. The harness checks this at compile time.
- **State size:** v3.3's tables hold about 36 MB: 65,536 vaults at 448 bytes each including the key (each vault now carries its claim and pin slots), plus 65,536 commits at 96 bytes. v2 held about 80 MB. This matters because every tick that changes a contract's state pays for hashing the whole state.
- **Envelope layout:** the commit record is exactly 224 bytes with no hidden padding (checked at compile time). The tests found and fixed an earlier padding bug, where the record had grown from 152 to 160 bytes.
- **K12:** the harness's K12 matches pycryptodome on the empty-input test vector and on a 152-byte message.

### Official-harness crash (resolved, cause found)

In PRIMEQUBIC's run 47958219139 (`9d6c9ea`, MSVC), `ReviewF9PinnedCommitsCannotFillCommitTable` stopped with `SEH exception 0xc0000005` (access violation) right after its "commits left" line. It passed in the mock on Linux and macOS.

Commit `e501e39` changed only the test:

- 65,536 preimages are no longer kept in a `std::vector`; they're rebuilt from the index;
- the attacker is funded with 10^13 QU instead of 10^16;
- flushed step markers were added, plus two diagnostic tests.

In run 47963472900 **all 36 tests passed** in the official harness, every `[F9]` marker printed through "end of test body", and both diagnostic tests passed. The contract was not changed.

How it was found: [docs/CRASH-DIAGNOSIS.md](docs/CRASH-DIAGNOSIS.md) describes the diagnostic suite, `ContractQPQVCrashDiag` in `test/contract_qpqv_crashdiag.cpp`. It has six variants, each changing one ingredient, plus a `cdb` run to capture the faulting point.

**Cause: found (run 47969946512, `b69dec2`).** It was the **10^16 balance in the test**, not the vector, not `getVault`, and not the contract.

| Variant (each in its own process, `--gtest_repeat=5`, MSVC) | Result |
|---|---|
| D0, exact original (vector + 10^16 + `getVault`) | crashes 5 / 5 |
| D1, vector only | passes 5 / 5 |
| D2, vector with `reserve()` | passes 5 / 5 |
| D3, 10^16 balance only | crashes 5 / 5 |
| D4, original without `getVault` | crashes 5 / 5 |
| D5, vector with no contract calls | passes 5 / 5 |

PRIMEQUBIC's own split (run 47968033157) agrees. `cdb` on D0, three runs, gave the same result each time: heap corruption (`c0000374`, then `c0000005`) in `ntdll!RtlFreeHeap`, called from `deinitSpectrum` (`src/spectrum/spectrum.h:565`) during `~ContractTesting`. The crash happens while the fixture is torn down, after the test body has finished.

**Mechanism** (PRIMEQUBIC's reading, checked against the core source):

- Core keeps balance statistics in `unsigned int entityCategoryPopulations[48]`, indexed by `63 - __lzcnt64(balance)`, the position of the balance's highest bit (`spectrum.h`, lines 27 and 102).
- The array is sized for `MAX_SUPPLY` = 2×10^14 < 2^48 (a `static_assert` at line 93), and nothing is checked at runtime.
- 10^16 ≈ 2^53.15 gives index 53, six past the end. In declaration order, indexes 48–51 fall on `dustThresholdBurnAll` and `dustThresholdBurnHalf`, and 52–53 on the `spectrumDigests` pointer. `deinitSpectrum` then frees a corrupted pointer.
- PRIMEQUBIC's own check used about 4×10^15 (index 51), which only touched `dustThresholdBurnHalf`. That's why it never crashed.

The exact memory layout is inferred from the declaration order, not dumped. Printing `&entityCategoryPopulations[48]` next to `&spectrumDigests` would confirm it.

**This touched QPQV's own tests too.** Three places funded identities with 10^15 (index 49), which writes into `dustThresholdBurnAll`. That's silent, but still out of bounds. All test balances are now at or below `MAX_SUPPLY`.

**Rule for tests that run in the official harness:** keep **every balance at or below `MAX_SUPPLY` (2×10^14)**. `MAX_AMOUNT` (10^15) is *not* a safe bound: any balance from 2^48 (about 2.8×10^14) up writes past the array. The mock now enforces this. It fails any test whose balance goes above `MAX_SUPPLY`, and it reproduces the MSVC pattern exactly: D0, D3 and D4 fail; D1, D2 and D5 pass.

In production this can't happen, because no balance can exceed the total supply. It only matters for tests that create QU out of thin air. A runtime check in core's test harness (for example in `increaseEnergy`) would catch it for every contract's tests, and that could be suggested upstream.

### Not run yet

- Nothing is outstanding in the official harness: from `e501e39`, all 36 tests and `qubic/contract-verify` pass there. That includes `RefusedPayoutLeavesVaultAndClaimUntouched`, which uses a different refusing destination there (QPUMP before its construction epoch).
- An audit, and an independent cryptographic review.

---

## Run the tests

```
./scripts/run_tests.sh                                       # unit + fuzz (about 30 s)
QPQV_FUZZ_SEEDS=100 ./scripts/run_tests.sh                   # deeper fuzz (about 1.5 min)
./scripts/run_crashdiag.sh                                   # crash-diagnosis variants (mock; see docs/CRASH-DIAGNOSIS.md)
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
test/contract_qpqv_crashdiag.cpp  diagnostic variants for the official-harness crash (run on demand)
docs/CRASH-DIAGNOSIS.md        how to run them under MSVC and read the result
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
| Procedure | 5 | Finalize(vaultId) | 0 (anyone with a balance can call it) |
| Procedure | 6 | Cancel(vaultId, cancelSecret) | CANCEL_FEE |
| System | — | POST_INCOMING_TRANSFER | Returns plain transfers sent by mistake; books other unsolicited QU |
| Function | 1 | GetVault(vaultId) | |
| Function | 2 | GetCommit(commitHash, vaultId) | vaultId is optional: also checks that vault's pin slot |
| Function | 3 | ComputeCommitHash(preimage) | Test vectors only; it sends the secret to the node |
| Function | 4 | GetInfo() | |

Excess invocation reward is refunded.

## Costs: what is spent and what comes back

All amounts are placeholders for a computor vote.

| Item | Amount | Comes back? |
|---|---|---|
| Create a vault | 1,000,000 QU fee | no |
| Deposit | 1,000 QU fee | no |
| Commit fee | 10,000 QU | no |
| **Commit deposit** | 1,000,000 QU, doubling with every eighth of the commit table in use (up to 128,000,000 QU when the table is nearly full) | **yes**, to the committer when the commit is used by a successful reveal. Lost only if the commit expires unused |
| Reveal | 10,000 QU fee | no |
| Cancel | 10,000 QU fee | no |
| Finalize | free | — |

So a normal withdrawal costs **20,000 QU in fees**, plus a deposit that is tied up for a few minutes and then returned. Fees go to the fee pool: each epoch, 20% is burned into the contract's execution reserve and 80% is paid to shareholders. The deposit escalation only bites when someone is spamming the table. In that case honest users have to tie up more capital temporarily, but they get it all back.

## Guardian powers

`Cancel` moves the vault to the guardian's backup lock, so whoever holds the guardian secrets can later withdraw everything. That suits a guardian **you control yourself**, such as a second device in a safe. It doesn't suit a third party you don't fully trust, and PRIMEQUBIC's design forbids that case entirely. Two directions to study, neither built yet:

- **A personal backup key with limited powers:** after a `Cancel`, the backup lock may only pay to one rescue destination fixed when the vault was created.
- **A protected rescue destination:** PRIMEQUBIC's direction. The rescue destination is itself a named post-quantum vault, never a plain address, with no blocking loop in the rescue chain. That needs vault-to-vault payments, which aren't implemented yet.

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
| An owner who goes silent | A reveal that is broadcast but never executed exposes the secret off-chain. If nobody rebroadcasts it during the window, an attacker's claim can complete on a vault without a guardian. Wallets and watchtowers must keep rebroadcasting it. |
| A temporarily full commit table | Commits are blinded, so they can't be limited per vault. An attacker can fill the shared commit table until the entries expire (400,000 ticks). Nobody can commit or withdraw meanwhile. Each round forfeits about 2.09 trillion QU of deposits at current parameters (review F9 residual). |
| A full vault table | The vault table holds 65,536 × `X_MULTIPLIER` vaults. Filling it costs about 65.5 billion QU in creation fees. After that, nobody can create a new vault, though existing vaults keep working. Table size and creation fee are parameters for the vote (review F10). |
| Wallet mistakes | A wallet that reveals without a confirmed commit, or builds a close-to-nobody request, gets its own vault stuck until the guardian recovers it. The first-seen rule stops an attacker using that leaked secret. |

So the protection has a precise scope: the period when individual FourQ keys can be broken but the network has not yet migrated. It does not replace the official migration.

## Bigger picture

This contract is the part that can ship **now**. Protecting *every* wallet, and the computors' own keys, needs a Qubic protocol upgrade:

- add post-quantum signatures,
- set a cut-off after which FourQ-only spends are refused,
- add a rescue path that proves knowledge of the seed (the same commit-reveal idea this contract already proves out).
