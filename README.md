# QPQV: QU Post-Quantum Vault

A draft Qubic smart contract that keeps QU safe from:

- **quantum computers, or a classical break of 256-bit elliptic curves.** A withdrawal is unlocked by a secret checked with the K12 hash, not by a FourQ signature. Forging signatures gets an attacker nothing.
- **impulsive selling.** Every withdrawal waits through a cooling-off period that the owner chooses.
- **wrench attacks and stolen seeds.** An optional guardian can veto any withdrawal before it pays out.

> **Status: draft. Not audited, not yet run in the official qubic/core test harness.**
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
4. **Then there's a waiting period.** If anyone else saw your combination and tries to use it, their envelope is **newer than yours**, and the oldest envelope always wins. So they lose.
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
   - never reuse a combination,
   - keep guardian secrets on a different seed from the owner's.
5. **Guardian app:** watch the vault with `GetVault`. If a claim appears that the owner didn't make, send `Cancel`.

**The one thing to be honest about:** the vault protects QU **while it is inside the vault**. Once QU is paid out to an ordinary Qubic address, that address is only as safe as FourQ. After Q-day, it's only safe once Qubic itself moves to post-quantum signatures. So until then, withdraw just before you spend, or keep value in vaults. The test `QuantumPayoutToPlainIdentityIsStillExposed` demonstrates exactly this.

---

## Tests run so far

All tests were run on Linux with the mock harness in `harness/`. The mock stands in for qubic/core's `ContractTesting` and QPI. The QPI API it mirrors was checked against the qubic/core sources from December 2026.

### Unit tests: 17, all passing

| Test | What it proves |
|---|---|
| CommitHashMatchesOffChainK12 | The contract's commit hash equals a K12 hash computed independently off-chain, so wallets can compute it locally |
| HappyPathWithdrawAndRotate | Full commit → reveal → wait → finalize: the right amount is paid, the lock rotates, the deposit is refunded, and the old secret is now useless |
| AttackerWhoLearnsSecretFromRevealCannotWin | An attacker who copies the secret from the owner's reveal is rejected (oldest commit wins) |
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

### Fuzz tests: 3, all passing

| Fuzzer | What it does | Checked after every step |
|---|---|---|
| FuzzRandomCalls | Random calls to every procedure with inputs drawn from meaningful and junk pools: known vault ids, secrets, locks, NULL, random ids, 0 / 1 / max amounts, wrong / exact / excess fees | Books balance (vault sum = totalLocked, deposit sum = totalCommitDeposits, contract balance = locked + fees + deposits); total QU supply is conserved; no negative balances; every procedure reached its success path |
| FuzzAdversarial | Four honest owners (two with guardians) run withdrawals by the wallet rules. The attacker learns **every** published secret, including reveals that were dropped and never included, and races, copies, spams, finalizes and cancels at random. Owners on guarded vaults are also coerced into handing over secrets | The attacker never receives a single QU; the books and total supply stay consistent; at the end every owner closes their vault and has received **every QU they deposited** |
| FuzzAdversarialQuantum | As above, plus the attacker can **forge any FourQ signature**. Every attacker transaction is sent *as* a random honest identity, it keeps stealing from plain wallets, and it makes forged secret-less calls (guessed reveals, cancels, re-creating vaults) | Same as above |

**How the quantum attack is simulated:** no test can run Shor's algorithm on a 256-bit curve. The tests simulate what that algorithm would *give* an attacker instead: the ability to sign as any identity and move any plain balance (`forgeTransfer`, and passing any identity as the caller). The one thing the attacker still can't do is invert K12, which is the only thing the vault relies on.

Fuzz campaigns run:

| Run | Seeds × steps | Result |
|---|---|---|
| Default (`run_tests.sh`) | 20 × 4,000 per fuzzer | 0 failures. Adversarial: 5,993 honest payouts, 116 attacker claims opened (all vetoed or displaced), 106 guardian cancels, 2,043 dropped reveals, 120 coercions. Quantum: 5,896 payouts, 121 attacker claims, 101 cancels, 118 coercions, 1,512 forged wallet thefts |
| Deep | 100 × 4,000 per fuzzer | 0 failures. Adversarial: 31,276 honest payouts, 587 attacker claims, 473 guardian cancels, 11,001 dropped reveals, 524 coercions. Quantum: 31,056 payouts, 563 attacker claims, 460 cancels, 541 coercions, 7,803 forged wallet thefts. Random calls: about 356,000 calls |

### Mutation testing: 33 / 33 caught

`tools/mutate.py` disables or weakens one safeguard at a time and reruns every test. A safeguard counts as covered only if some test fails without it. All 33 mutations were caught:

- **Oldest commit wins:** rule flipped; rule removed.
- **Reveal:**
  - secret not checked
  - commit not required
  - commit age not checked
  - commit not consumed
  - close-to-nobody allowed
  - window re-anchored on takeover
  - fee not booked
  - deposit not refunded
  - deposit refunded to the wrong party
- **Finalize:**
  - wait not enforced
  - payout not capped at the balance
  - lock not rotated
  - claim not removed
  - totalLocked not reduced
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

The first full mutation run found **one gap**: refunding the deposit to the revealer instead of the committer went unnoticed. `CommitDepositGoesBackToCommitterNotRevealer` was added to cover it.

### Other checks

- **Banned-token scan:** none of the tokens that Qubic forbids in contract code (as listed in qpi.h) appear in `contracts/QPQV.h`.
- **Input sizes:** every procedure input fits under Qubic's 1,024-byte limit. The harness checks this at compile time.
- **Envelope layout:** the commit record is exactly 224 bytes with no hidden padding (checked at compile time). The tests found and fixed an earlier padding bug, where the record had grown from 152 to 160 bytes.
- **K12:** the harness's K12 matches pycryptodome on the empty-input test vector and on a 152-byte message.

### Not run yet

- The official `qubic/core` GoogleTest harness. It targets MSVC/UEFI and did not build with Linux clang 18 here. Apply `patches/test_CMakeLists.patch`; the test files are written for that harness too.
- The official `qubic/contract-verify` checker. It could not be built here because `flex` was missing.
- An audit.

---

## Run the tests

```
./scripts/run_tests.sh                                       # unit + fuzz (about 50 s)
QPQV_FUZZ_SEEDS=100 ./scripts/run_tests.sh                   # deeper fuzz (about 4 min)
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

## Bigger picture

This contract is the part that can ship **now**. Protecting *every* wallet, and the computors' own keys, needs a Qubic protocol upgrade:

- add post-quantum signatures,
- set a cut-off after which FourQ-only spends are refused,
- add a rescue path that proves knowledge of the seed (the same commit-reveal idea this contract already proves out).
