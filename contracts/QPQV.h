using namespace QPI;

// ============================================================================
// QPQV - QU Post-Quantum Vault (DRAFT v3.3, not audited)
//
// PURPOSE
//   Holds QU so that it can only be withdrawn by someone who knows a secret
//   whose K12 hash was registered as the lock of the vault. No elliptic curve
//   is involved in authorising a withdrawal, so forging the FourQ / SchnorrQ
//   signature of any identity (by a quantum computer or by a classical break
//   of 256-bit curves) does not let an attacker move vault funds. The outer
//   transactions are still FourQ-signed, but the signer is irrelevant: any
//   identity (or a relayer) may submit them.
//
//   Three threats are covered:
//     quantum / curve break  - authorisation is a K12 preimage, not a signature
//     impulsive selling      - every withdrawal waits out delayTicks
//     wrench / stolen seed   - an optional guardian can veto any open claim
//
// FLOW (commit - reveal - challenge - finalize)
//   1. CreateVault(vaultId, lock = K12(secret_0), delayTicks, cancelLock,
//      backupLock) with deposit. cancelLock and backupLock are optional
//      (both NULL_ID = no guardian).
//   2. Commit(commitHash) where commitHash = K12(CommitPreimage), see below.
//      The hash reveals nothing: not the vault, not the amount, not the
//      destination. The commit carries a refundable deposit.
//   3. After the commit is confirmed on chain (and at least
//      QPQV_MIN_COMMIT_AGE_TICKS old), Reveal. This publishes secret_i,
//      opens a claim on the vault and refunds the commit deposit.
//   4. Challenge window of delayTicks ticks. If the same secret is revealed
//      again with a commit that is OLDER than the one of the open claim, the
//      older commit replaces the claim. An attacker only learns secret_i when
//      the owner reveals it, so every attacker commit is younger than the
//      owner commit: oldest commit wins means the owner wins.
//      Two more rules close the gaps around that:
//        first seen  - the first tick a correct secret reaches the chain, in a
//                      successful OR failed reveal, is recorded. Only commits
//                      older than that tick can be used for this lock.
//        min delay   - a reveal can be broadcast for a future tick (core keeps
//                      about 10 minutes, 2666 ticks, of pending transactions),
//                      so attackers may see it early. delayTicks is at least
//                      3000 so the owner reveal always lands inside the window
//                      of any claim built from the early sighting.
//      During the window the guardian may Cancel (see GUARDIAN).
//   5. Finalize(vaultId), callable by anyone, after the window: pays
//      min(amount, balance) to destination, rotates lock to nextLock and
//      applies any guardian change.
//      nextLock == NULL_ID closes the vault and pays out the full balance
//      (destination must then be a real identity, not NULL_ID and not this
//      contract). destination == NULL_ID or this contract, with a real
//      nextLock, pays nothing: it only rotates the lock and optionally changes
//      delay or guardian.
//
// GUARDIAN (wrench attacks, stolen seeds)
//   cancelLock = K12(cancelSecret) and backupLock = K12(backupSecret) are
//   registered in advance. Both secrets are held by the guardian (a second
//   device in a safe, a trusted person, a multisig service), never by the
//   everyday wallet. Cancel(vaultId, cancelSecret), at any time:
//     - deletes any open claim (nothing is paid),
//     - moves the vault lock to backupLock,
//     - disarms the guardian (cancelLock = backupLock = NULL_ID).
//   Cancel has no caller-chosen parameters, so copying or front-running a
//   Cancel transaction can only produce the same result. After a Cancel the
//   guardian, using backupSecret, rotates the vault back to a fresh owner
//   lock and re-arms a fresh guardian with an ordinary commit / reveal.
//   Guardian changes requested by the owner (guardianAction = 1) only take
//   effect at Finalize, so the current guardian can veto them in the window.
//   Trust model: the guardian can move funds to the backup lock and later
//   withdraw with backupSecret. Use a guardian you control or trust.
//
// COMMIT PREIMAGE (exact byte layout hashed by K12, 224 bytes, no padding)
//   offset   0: id     vaultId
//   offset  32: id     secret
//   offset  64: id     destination
//   offset  96: id     nextLock
//   offset 128: id     nextCancelLock     (used if guardianAction == 1)
//   offset 160: id     nextBackupLock     (used if guardianAction == 1)
//   offset 192: uint64 amount
//   offset 200: uint64 newDelayTicks      (0 = keep current delay)
//   offset 208: uint64 guardianAction     (0 = keep guardian, 1 = replace)
//   offset 216: uint64 domain             (must equal QPQV_COMMIT_DOMAIN)
//
// COMMIT DEPOSIT (anti-spam)
//   Commits are blinded, so they cannot be limited per vault. Instead each
//   commit locks a deposit of QPQV_COMMIT_DEPOSIT_BASE doubled for every
//   eighth of the commit table already in use (up to 128 x base). The
//   deposit goes back to the committing identity when its commit is consumed
//   by a successful Reveal. Commits never revealed are pruned at END_EPOCH
//   after QPQV_COMMIT_EXPIRY_TICKS and their deposit is forfeited to the fee
//   pool. Filling the table therefore ties up and eventually burns a large
//   amount of capital, while honest users pay only the small commit fee.
//
// WALLET RULES (security depends on these)
//   - Derive secrets from the existing seed, for example
//     secret_i = K12(subseed, QPQV tag, vault index, i). Shor recovers the
//     FourQ private key, not the subseed, so the seed stays a valid
//     post-quantum secret and users need no new backup. Guardian secrets
//     must come from a DIFFERENT seed held by the guardian.
//   - Never reveal before GetCommit confirms the commit exists and is at
//     least QPQV_MIN_COMMIT_AGE_TICKS old at the target tick. A reveal that
//     fails after publishing the secret leaks the secret.
//   - Compute commit hashes locally. ComputeCommitHash exists for test
//     vectors only; calling it sends the secret to a node.
//   - Never reuse a secret. Each reveal must use a fresh nextLock, and a
//     guardian replacement must use fresh guardian secrets.
//   - Never build a commit with nextLock == NULL_ID and a destination of
//     NULL_ID or this contract. Reveal rejects it; the first-seen rule then
//     blocks everyone else, but the owner also needs the guardian to recover.
//   - Broadcast the reveal for the nearest possible tick, never far ahead.
//   - Keep rebroadcasting a broadcast reveal until it executes. A dropped
//     reveal exposes the secret off-chain, where the first-seen rule cannot
//     record it; on a vault without a guardian the owner must land the reveal
//     inside the window of any claim an attacker opens from it.
//   - With guardianAction == 1, set both next guardian locks or neither
//     (neither = remove guardian). A half-set pair is ignored at Finalize.
//   - Choose delayTicks long enough for the owner to re-broadcast a dropped
//     reveal and for the guardian to react. Long delays double as the
//     anti-wrench and anti-impulse cooling-off period.
//
// FEES (placeholders, intended for computor / shareholder vote)
//   Retained fees go to feePool. At END_EPOCH a share is burned into the
//   contract execution fee reserve and the rest is paid as dividends.
//
// INVARIANT
//   Contract spectrum balance == sum of vault balances + feePool
//                                + sum of live commit deposits (in the shared
//                                table and in vault pin slots).
//   Plain transfers sent to the contract address by mistake are returned
//   (POST_INCOMING_TRANSFER); other unsolicited QU go to the fee pool.
//
// REVIEW HISTORY
//   v3.3 keeps a too-early commit in a pin slot inside its vault (one per
//   vault, oldest wins, released when the lock changes) instead of pinning
//   it in the shared commit table, which could otherwise be filled for good.
//   v3.2 returns plain transfers sent to the contract address by mistake and
//   books any other unsolicited QU, so they can no longer break the books.
//   v3.1 checks the result of every payout transfer (a refused transfer leaves
//   the vault and claim untouched) and pins a commit that was revealed too
//   early, so it is never pruned.
//   v3 fixes two findings from the PRIMEQUBIC review of commit 265daf2, both
//   reproduced in the official qubic/core harness: a payout to this contract
//   orphaned QU, and a full claim table rejected a correct secret after it was
//   published. v3 also adds the first-seen rule and the 3000-tick minimum delay.
// ============================================================================

constexpr uint64 QPQV_MAX_VAULTS = 65536ULL * X_MULTIPLIER;    // 2^16; every vault carries its own claim slot
constexpr uint64 QPQV_MAX_COMMITS = 65536ULL;                  // 2^16

constexpr uint64 QPQV_COMMIT_DOMAIN = 0x5651505156515052ULL;   // tag hashed into every commit (v2)

constexpr uint32 QPQV_MIN_COMMIT_AGE_TICKS = 3;     // commit must be this many ticks older than the reveal
constexpr uint32 QPQV_COMMIT_EXPIRY_TICKS = 400000; // unrevealed commits older than this are pruned at END_EPOCH
constexpr uint32 QPQV_MIN_DELAY_TICKS = 3000;       // minimum challenge window. Must exceed the pending
                                                    // transaction horizon (core: 10 minutes at 225 ms per
                                                    // tick = 2666 ticks), because a reveal broadcast for a
                                                    // future tick is visible to attackers before it lands.
constexpr uint32 QPQV_MAX_DELAY_TICKS = 1000000;    // maximum challenge window

constexpr uint64 QPQV_CREATE_FEE = 1000000ULL;
constexpr uint64 QPQV_DEPOSIT_FEE = 1000ULL;
constexpr uint64 QPQV_COMMIT_FEE = 10000ULL;
constexpr uint64 QPQV_COMMIT_DEPOSIT_BASE = 1000000ULL; // refundable, doubles per eighth of table in use
constexpr uint64 QPQV_COMMIT_DEPOSIT_STEPS = 8ULL;
constexpr uint64 QPQV_REVEAL_FEE = 10000ULL;
constexpr uint64 QPQV_CANCEL_FEE = 10000ULL;
constexpr uint64 QPQV_BURN_PERCENT = 20ULL;         // share of epoch fees burned into the execution fee reserve

// Return codes
constexpr uint8 QPQV_SUCCESS = 0;
constexpr uint8 QPQV_ERR_INSUFFICIENT_FEE = 1;
constexpr uint8 QPQV_ERR_INVALID_PARAMS = 2;
constexpr uint8 QPQV_ERR_VAULT_EXISTS = 3;
constexpr uint8 QPQV_ERR_VAULT_NOT_FOUND = 4;
constexpr uint8 QPQV_ERR_CAPACITY = 5;
constexpr uint8 QPQV_ERR_COMMIT_EXISTS = 6;
constexpr uint8 QPQV_ERR_WRONG_SECRET = 7;
constexpr uint8 QPQV_ERR_COMMIT_NOT_FOUND = 8;
constexpr uint8 QPQV_ERR_COMMIT_TOO_YOUNG = 9;
constexpr uint8 QPQV_ERR_OLDER_CLAIM_EXISTS = 10;
constexpr uint8 QPQV_ERR_NO_CLAIM = 11;
constexpr uint8 QPQV_ERR_WINDOW_OPEN = 12;
constexpr uint8 QPQV_ERR_NO_GUARDIAN = 13;
constexpr uint8 QPQV_ERR_COMMIT_AFTER_SEEN = 14;
constexpr uint8 QPQV_ERR_TRANSFER_FAILED = 15;

// Log types
constexpr uint32 QPQV_LOG_CREATED = 1;
constexpr uint32 QPQV_LOG_DEPOSIT = 2;
constexpr uint32 QPQV_LOG_COMMIT = 3;
constexpr uint32 QPQV_LOG_CLAIM_OPENED = 4;
constexpr uint32 QPQV_LOG_CLAIM_REPLACED = 5;
constexpr uint32 QPQV_LOG_FINALIZED = 6;
constexpr uint32 QPQV_LOG_CLOSED = 7;
constexpr uint32 QPQV_LOG_CANCELLED = 8;
constexpr uint32 QPQV_LOG_FAILURE = 9;

struct QPQV2
{
};

struct QPQV : public ContractBase
{
public:
    // ------------------------------------------------------------------
    // Types
    // ------------------------------------------------------------------
    struct Claim
    {
        id destination;
        id nextLock;
        id nextCancelLock;
        id nextBackupLock;
        uint64 amount;
        uint64 newDelayTicks;
        uint64 guardianAction;
        uint32 commitTick;       // tick of the commit backing this claim (lower wins)
        uint32 windowStartTick;  // tick the first claim on this lock was opened, never moves
    };

    struct CommitInfo
    {
        id committer;            // receives the deposit back when the commit is used or released
        uint64 deposit;
        uint32 tick;
    };

    struct Vault
    {
        id lock;                 // K12(current owner secret)
        id cancelLock;           // K12(guardian cancel secret), NULL_ID = no guardian
        id backupLock;           // K12(guardian backup secret), lock after a Cancel
        Claim claim;             // the one open claim, valid if hasClaim. Stored in the vault so that a
                                 // claim slot can never run out (a full separate table leaked secrets)
        id pinnedCommitHash;     // a commit for the CURRENT lock that was revealed too early, valid if
        CommitInfo pinnedCommit; // hasPin. Moved out of the shared commit table into its vault, so it is
                                 // never pruned and pins can never fill the shared table (one per vault)
        uint64 balance;
        uint64 sequence;         // number of completed Finalize calls, helps wallets find secret index
        uint64 cancelCount;
        uint32 delayTicks;       // challenge window length
        uint32 createdTick;
        uint32 secretSeenTick;   // first tick a correct secret for the current lock reached the chain, 0 = never
        bit hasClaim;
        bit hasPin;
    };

    struct CommitPreimage
    {
        id vaultId;
        id secret;
        id destination;
        id nextLock;
        id nextCancelLock;
        id nextBackupLock;
        uint64 amount;
        uint64 newDelayTicks;
        uint64 guardianAction;
        uint64 domain;
    };

    struct Logger
    {
        uint32 _contractIndex;
        uint32 _type;
        id vaultId;
        id destination;
        uint64 amount;
        uint8 code;
        sint8 _terminator;
    };

    struct StateData
    {
        HashMap<id, Vault, QPQV_MAX_VAULTS> vaults;
        HashMap<id, CommitInfo, QPQV_MAX_COMMITS> commits;  // commitHash -> commit info

        uint64 totalLocked;
        uint64 totalCommitDeposits;
        uint64 openClaims;
        uint64 feePool;
        uint64 totalFeesEarned;
        uint64 totalForfeited;
        uint64 totalBurned;
        uint64 totalDividends;
        uint64 totalReturnedTransfers;   // plain transfers sent here by mistake and sent back
        uint64 totalUnsolicitedIncome;   // QU that arrived outside any procedure and could not be returned
    };

    // ------------------------------------------------------------------
    // Functions (read only)
    // ------------------------------------------------------------------
    struct GetVault_input
    {
        id vaultId;
    };
    struct GetVault_output
    {
        Vault vault;
        Claim claim;
        uint32 finalizeTick;     // first tick Finalize succeeds, 0 if no claim
        bit exists;
        bit hasClaim;
        bit hasGuardian;
    };
    struct GetVault_locals
    {
    };

    PUBLIC_FUNCTION_WITH_LOCALS(GetVault)
    {
        output.exists = state.get().vaults.get(input.vaultId, output.vault);
        output.hasClaim = false;
        output.hasGuardian = false;
        output.finalizeTick = 0;
        if (output.exists)
        {
            output.hasGuardian = (output.vault.cancelLock != NULL_ID);
            output.hasClaim = output.vault.hasClaim;
            output.claim = output.vault.claim;
            if (output.hasClaim)
            {
                output.finalizeTick = output.claim.windowStartTick + output.vault.delayTicks;
            }
        }
    }

    struct GetCommit_input
    {
        id commitHash;
        id vaultId;              // optional: also look in this vault pin slot
    };
    struct GetCommit_output
    {
        CommitInfo info;
        bit exists;
        bit pinned;              // found in the pin slot of vaultId, not in the shared table
    };
    struct GetCommit_locals
    {
        Vault vault;
    };

    PUBLIC_FUNCTION_WITH_LOCALS(GetCommit)
    {
        output.exists = state.get().commits.get(input.commitHash, output.info);
        output.pinned = false;
        if (!output.exists && input.vaultId != NULL_ID && state.get().vaults.get(input.vaultId, locals.vault)
            && locals.vault.hasPin && locals.vault.pinnedCommitHash == input.commitHash)
        {
            output.info = locals.vault.pinnedCommit;
            output.exists = true;
            output.pinned = true;
        }
    }

    // Test-vector helper. Wallets must hash locally: calling this sends the secret to a node.
    struct ComputeCommitHash_input
    {
        CommitPreimage preimage;
    };
    struct ComputeCommitHash_output
    {
        id commitHash;
        id lockOfSecret;
    };

    PUBLIC_FUNCTION(ComputeCommitHash)
    {
        output.commitHash = qpi.K12(input.preimage);
        output.lockOfSecret = qpi.K12(input.preimage.secret);
    }

    struct GetInfo_input
    {
    };
    struct GetInfo_output
    {
        uint64 numberOfVaults;
        uint64 numberOfCommits;
        uint64 numberOfClaims;
        uint64 totalLocked;
        uint64 totalCommitDeposits;
        uint64 feePool;
        uint64 totalFeesEarned;
        uint64 totalForfeited;
        uint64 totalBurned;
        uint64 totalDividends;
        uint64 totalReturnedTransfers;
        uint64 totalUnsolicitedIncome;
        uint64 createFee;
        uint64 depositFee;
        uint64 commitFee;
        uint64 currentCommitDeposit;   // deposit required for the next Commit
        uint64 revealFee;
        uint64 cancelFee;
        uint32 minCommitAgeTicks;
        uint32 minDelayTicks;
        uint32 maxDelayTicks;
        uint32 commitExpiryTicks;
    };
    struct GetInfo_locals
    {
        uint64 step;
    };

    PUBLIC_FUNCTION_WITH_LOCALS(GetInfo)
    {
        output.numberOfVaults = state.get().vaults.population();
        output.numberOfCommits = state.get().commits.population();
        output.numberOfClaims = state.get().openClaims;
        output.totalLocked = state.get().totalLocked;
        output.totalCommitDeposits = state.get().totalCommitDeposits;
        output.feePool = state.get().feePool;
        output.totalFeesEarned = state.get().totalFeesEarned;
        output.totalForfeited = state.get().totalForfeited;
        output.totalBurned = state.get().totalBurned;
        output.totalDividends = state.get().totalDividends;
        output.totalReturnedTransfers = state.get().totalReturnedTransfers;
        output.totalUnsolicitedIncome = state.get().totalUnsolicitedIncome;
        output.createFee = QPQV_CREATE_FEE;
        output.depositFee = QPQV_DEPOSIT_FEE;
        output.commitFee = QPQV_COMMIT_FEE;
        locals.step = div(state.get().commits.population() * QPQV_COMMIT_DEPOSIT_STEPS, QPQV_MAX_COMMITS);
        output.currentCommitDeposit = QPQV_COMMIT_DEPOSIT_BASE << locals.step;
        output.revealFee = QPQV_REVEAL_FEE;
        output.cancelFee = QPQV_CANCEL_FEE;
        output.minCommitAgeTicks = QPQV_MIN_COMMIT_AGE_TICKS;
        output.minDelayTicks = QPQV_MIN_DELAY_TICKS;
        output.maxDelayTicks = QPQV_MAX_DELAY_TICKS;
        output.commitExpiryTicks = QPQV_COMMIT_EXPIRY_TICKS;
    }

    // ------------------------------------------------------------------
    // Procedures
    // ------------------------------------------------------------------

    // 1. CreateVault: invocation reward = QPQV_CREATE_FEE + initial deposit.
    struct CreateVault_input
    {
        id vaultId;              // chosen by wallet, e.g. K12(subseed, tag, index). Must be unused.
        id lock;                 // K12(secret_0)
        id cancelLock;           // K12(guardian cancel secret) or NULL_ID
        id backupLock;           // K12(guardian backup secret) or NULL_ID
        uint32 delayTicks;
    };
    struct CreateVault_output
    {
        uint8 returnCode;
    };
    struct CreateVault_locals
    {
        Vault vault;
        Logger logger;
        uint64 deposit;
    };

    PUBLIC_PROCEDURE_WITH_LOCALS(CreateVault)
    {
        locals.logger._contractIndex = SELF_INDEX;
        locals.logger.vaultId = input.vaultId;

        if (qpi.invocationReward() < (sint64)QPQV_CREATE_FEE)
        {
            output.returnCode = QPQV_ERR_INSUFFICIENT_FEE;
        }
        else if (input.vaultId == NULL_ID || input.lock == NULL_ID
            || input.delayTicks < QPQV_MIN_DELAY_TICKS || input.delayTicks > QPQV_MAX_DELAY_TICKS
            || (input.cancelLock == NULL_ID) != (input.backupLock == NULL_ID))
        {
            output.returnCode = QPQV_ERR_INVALID_PARAMS;
        }
        else if (state.get().vaults.contains(input.vaultId))
        {
            output.returnCode = QPQV_ERR_VAULT_EXISTS;
        }
        else if (state.get().vaults.population() >= QPQV_MAX_VAULTS)
        {
            output.returnCode = QPQV_ERR_CAPACITY;
        }
        else
        {
            output.returnCode = QPQV_SUCCESS;
        }

        if (output.returnCode != QPQV_SUCCESS)
        {
            if (qpi.invocationReward() > 0)
            {
                qpi.transfer(qpi.invocator(), qpi.invocationReward());
            }
            locals.logger._type = QPQV_LOG_FAILURE;
            locals.logger.code = output.returnCode;
            LOG_INFO(locals.logger);
            return;
        }

        locals.deposit = (uint64)qpi.invocationReward() - QPQV_CREATE_FEE;
        locals.vault.lock = input.lock;
        locals.vault.cancelLock = input.cancelLock;
        locals.vault.backupLock = input.backupLock;
        locals.vault.balance = locals.deposit;
        locals.vault.sequence = 0;
        locals.vault.cancelCount = 0;
        locals.vault.delayTicks = input.delayTicks;
        locals.vault.createdTick = qpi.tick();
        state.mut().vaults.set(input.vaultId, locals.vault);

        state.mut().totalLocked += locals.deposit;
        state.mut().feePool += QPQV_CREATE_FEE;
        state.mut().totalFeesEarned += QPQV_CREATE_FEE;

        locals.logger._type = QPQV_LOG_CREATED;
        locals.logger.amount = locals.deposit;
        locals.logger.code = QPQV_SUCCESS;
        LOG_INFO(locals.logger);
    }

    // 2. Deposit: anyone may top up any vault. Reward = QPQV_DEPOSIT_FEE + amount.
    struct Deposit_input
    {
        id vaultId;
    };
    struct Deposit_output
    {
        uint8 returnCode;
        uint64 newBalance;
    };
    struct Deposit_locals
    {
        Vault vault;
        Logger logger;
        uint64 amount;
    };

    PUBLIC_PROCEDURE_WITH_LOCALS(Deposit)
    {
        locals.logger._contractIndex = SELF_INDEX;
        locals.logger.vaultId = input.vaultId;

        if (qpi.invocationReward() <= (sint64)QPQV_DEPOSIT_FEE)
        {
            output.returnCode = QPQV_ERR_INSUFFICIENT_FEE;
        }
        else if (!state.get().vaults.get(input.vaultId, locals.vault))
        {
            output.returnCode = QPQV_ERR_VAULT_NOT_FOUND;
        }
        else
        {
            output.returnCode = QPQV_SUCCESS;
        }

        if (output.returnCode != QPQV_SUCCESS)
        {
            if (qpi.invocationReward() > 0)
            {
                qpi.transfer(qpi.invocator(), qpi.invocationReward());
            }
            locals.logger._type = QPQV_LOG_FAILURE;
            locals.logger.code = output.returnCode;
            LOG_INFO(locals.logger);
            return;
        }

        locals.amount = (uint64)qpi.invocationReward() - QPQV_DEPOSIT_FEE;
        locals.vault.balance += locals.amount;
        state.mut().vaults.set(input.vaultId, locals.vault);
        state.mut().totalLocked += locals.amount;
        state.mut().feePool += QPQV_DEPOSIT_FEE;
        state.mut().totalFeesEarned += QPQV_DEPOSIT_FEE;
        output.newBalance = locals.vault.balance;

        locals.logger._type = QPQV_LOG_DEPOSIT;
        locals.logger.amount = locals.amount;
        locals.logger.code = QPQV_SUCCESS;
        LOG_INFO(locals.logger);
    }

    // 3. Commit: store a blinded commitment.
    //    Reward >= QPQV_COMMIT_FEE + current deposit, excess refunded.
    struct Commit_input
    {
        id commitHash;
    };
    struct Commit_output
    {
        uint8 returnCode;
        uint32 tick;
        uint64 depositLocked;
    };
    struct Commit_locals
    {
        CommitInfo info;
        Logger logger;
        uint64 step;
        uint64 deposit;
    };

    PUBLIC_PROCEDURE_WITH_LOCALS(Commit)
    {
        locals.logger._contractIndex = SELF_INDEX;

        locals.step = div(state.get().commits.population() * QPQV_COMMIT_DEPOSIT_STEPS, QPQV_MAX_COMMITS);
        locals.deposit = QPQV_COMMIT_DEPOSIT_BASE << locals.step;

        if (qpi.invocationReward() < (sint64)(QPQV_COMMIT_FEE + locals.deposit))
        {
            output.returnCode = QPQV_ERR_INSUFFICIENT_FEE;
        }
        else if (input.commitHash == NULL_ID)
        {
            output.returnCode = QPQV_ERR_INVALID_PARAMS;
        }
        else if (state.get().commits.contains(input.commitHash))
        {
            output.returnCode = QPQV_ERR_COMMIT_EXISTS;
        }
        else if (state.get().commits.population() >= QPQV_MAX_COMMITS)
        {
            output.returnCode = QPQV_ERR_CAPACITY;
        }
        else
        {
            output.returnCode = QPQV_SUCCESS;
        }

        if (output.returnCode != QPQV_SUCCESS)
        {
            if (qpi.invocationReward() > 0)
            {
                qpi.transfer(qpi.invocator(), qpi.invocationReward());
            }
            locals.logger._type = QPQV_LOG_FAILURE;
            locals.logger.code = output.returnCode;
            LOG_INFO(locals.logger);
            return;
        }

        if (qpi.invocationReward() > (sint64)(QPQV_COMMIT_FEE + locals.deposit))
        {
            qpi.transfer(qpi.invocator(), qpi.invocationReward() - (sint64)(QPQV_COMMIT_FEE + locals.deposit));
        }

        locals.info.committer = qpi.invocator();
        locals.info.deposit = locals.deposit;
        locals.info.tick = qpi.tick();
        state.mut().commits.set(input.commitHash, locals.info);
        state.mut().totalCommitDeposits += locals.deposit;
        state.mut().feePool += QPQV_COMMIT_FEE;
        state.mut().totalFeesEarned += QPQV_COMMIT_FEE;

        output.tick = locals.info.tick;
        output.depositLocked = locals.deposit;
        locals.logger._type = QPQV_LOG_COMMIT;
        locals.logger.amount = locals.deposit;
        locals.logger.code = QPQV_SUCCESS;
        LOG_INFO(locals.logger);
    }

    // 4. Reveal: publish the secret and open (or take over) the claim on a vault.
    //    Reward >= QPQV_REVEAL_FEE, excess refunded. The fee is kept even when the
    //    reveal is rejected. On success the commit deposit goes back to its committer.
    //
    //    Once the secret has been checked it is public, so every later rejection
    //    still records the FIRST tick a correct secret for this lock reached the
    //    chain (secretSeenTick). Only commits older than that tick can ever be
    //    used for this lock, so a secret leaked by a failed reveal is worthless
    //    to anyone who did not commit before it became public.
    struct Reveal_input
    {
        id vaultId;
        id secret;
        id destination;          // NULL_ID: rotate lock without paying out. Contract itself: kept in vault.
        id nextLock;             // NULL_ID closes the vault and pays the full balance
        id nextCancelLock;
        id nextBackupLock;
        uint64 amount;
        uint64 newDelayTicks;    // 0 = keep current delay
        uint64 guardianAction;   // 0 = keep guardian, 1 = replace with next locks
    };
    struct Reveal_output
    {
        uint8 returnCode;
        uint32 finalizeTick;
    };
    struct Reveal_locals
    {
        Vault vault;
        Claim claim;
        CommitInfo info;
        CommitInfo released;
        CommitPreimage pre;
        Logger logger;
        id commitHash;
        bit fromPin;
    };

    PUBLIC_PROCEDURE_WITH_LOCALS(Reveal)
    {
        locals.logger._contractIndex = SELF_INDEX;
        locals.logger.vaultId = input.vaultId;
        locals.logger.destination = input.destination;
        locals.logger.amount = input.amount;

        if (qpi.invocationReward() < (sint64)QPQV_REVEAL_FEE)
        {
            if (qpi.invocationReward() > 0)
            {
                qpi.transfer(qpi.invocator(), qpi.invocationReward());
            }
            output.returnCode = QPQV_ERR_INSUFFICIENT_FEE;
            locals.logger._type = QPQV_LOG_FAILURE;
            locals.logger.code = output.returnCode;
            LOG_INFO(locals.logger);
            return;
        }
        if (qpi.invocationReward() > (sint64)QPQV_REVEAL_FEE)
        {
            qpi.transfer(qpi.invocator(), qpi.invocationReward() - (sint64)QPQV_REVEAL_FEE);
        }
        state.mut().feePool += QPQV_REVEAL_FEE;
        state.mut().totalFeesEarned += QPQV_REVEAL_FEE;

        if (!state.get().vaults.get(input.vaultId, locals.vault))
        {
            output.returnCode = QPQV_ERR_VAULT_NOT_FOUND;
        }
        else if (qpi.K12(input.secret) != locals.vault.lock)
        {
            output.returnCode = QPQV_ERR_WRONG_SECRET;
        }
        else
        {
            output.returnCode = QPQV_SUCCESS;
        }

        if (output.returnCode != QPQV_SUCCESS)
        {
            locals.logger._type = QPQV_LOG_FAILURE;
            locals.logger.code = output.returnCode;
            LOG_INFO(locals.logger);
            return;
        }

        // The correct secret is now public. Record the first sighting before anything can fail.
        if (locals.vault.secretSeenTick == 0)
        {
            locals.vault.secretSeenTick = qpi.tick();
            state.mut().vaults.set(input.vaultId, locals.vault);
        }

        locals.pre.vaultId = input.vaultId;
        locals.pre.secret = input.secret;
        locals.pre.destination = input.destination;
        locals.pre.nextLock = input.nextLock;
        locals.pre.nextCancelLock = input.nextCancelLock;
        locals.pre.nextBackupLock = input.nextBackupLock;
        locals.pre.amount = input.amount;
        locals.pre.newDelayTicks = input.newDelayTicks;
        locals.pre.guardianAction = input.guardianAction;
        locals.pre.domain = QPQV_COMMIT_DOMAIN;
        locals.commitHash = qpi.K12(locals.pre);

        // The commit is either in the shared table or pinned in this vault.
        if (state.get().commits.get(locals.commitHash, locals.info))
        {
            locals.fromPin = false;
        }
        else if (locals.vault.hasPin && locals.vault.pinnedCommitHash == locals.commitHash)
        {
            locals.info = locals.vault.pinnedCommit;
            locals.fromPin = true;
        }
        else
        {
            output.returnCode = QPQV_ERR_COMMIT_NOT_FOUND;
        }

        if (output.returnCode == QPQV_SUCCESS)
        {
            if (locals.info.tick >= locals.vault.secretSeenTick)
            {
                // Committed at or after the first public sighting of this secret.
                output.returnCode = QPQV_ERR_COMMIT_AFTER_SEEN;
            }
            else if (qpi.tick() < locals.info.tick + QPQV_MIN_COMMIT_AGE_TICKS)
            {
                // Valid commit, older than the first sighting, revealed too early. After the secret is
                // public no newer commit can ever be used for this lock, so keep this one alive: move it
                // out of the shared table into the vault pin slot (one per vault, oldest commit wins).
                output.returnCode = QPQV_ERR_COMMIT_TOO_YOUNG;
                if (!locals.fromPin && (!locals.vault.hasPin || locals.info.tick < locals.vault.pinnedCommit.tick))
                {
                    if (locals.vault.hasPin)
                    {
                        // The younger pinned commit gives way; its deposit goes back to its committer.
                        locals.released = locals.vault.pinnedCommit;
                        state.mut().totalCommitDeposits -= locals.released.deposit;
                        if (locals.released.deposit > 0
                            && qpi.transfer(locals.released.committer, (sint64)locals.released.deposit) < 0)
                        {
                            state.mut().feePool += locals.released.deposit;
                            state.mut().totalForfeited += locals.released.deposit;
                        }
                    }
                    locals.vault.pinnedCommitHash = locals.commitHash;
                    locals.vault.pinnedCommit = locals.info;
                    locals.vault.hasPin = true;
                    state.mut().vaults.set(input.vaultId, locals.vault);
                    state.mut().commits.removeByKey(locals.commitHash);   // deposit now held by the pin
                    state.mut().commits.cleanupIfNeeded();
                }
            }
            else if (input.nextLock == NULL_ID && (input.destination == NULL_ID || input.destination == SELF))
            {
                // Closing to nobody or to the contract itself would strand the balance.
                output.returnCode = QPQV_ERR_INVALID_PARAMS;
            }
            else if (locals.vault.hasClaim && locals.vault.claim.commitTick <= locals.info.tick)
            {
                // Oldest commit wins. Ties go to the claim already recorded.
                output.returnCode = QPQV_ERR_OLDER_CLAIM_EXISTS;
            }
        }

        if (output.returnCode != QPQV_SUCCESS)
        {
            locals.logger._type = QPQV_LOG_FAILURE;
            locals.logger.code = output.returnCode;
            LOG_INFO(locals.logger);
            return;
        }

        locals.claim.destination = input.destination;
        locals.claim.nextLock = input.nextLock;
        locals.claim.nextCancelLock = input.nextCancelLock;
        locals.claim.nextBackupLock = input.nextBackupLock;
        locals.claim.amount = input.amount;
        locals.claim.newDelayTicks = input.newDelayTicks;
        locals.claim.guardianAction = input.guardianAction;
        locals.claim.commitTick = locals.info.tick;
        if (locals.vault.hasClaim)
        {
            // The challenge window is anchored to the first reveal of this lock.
            locals.claim.windowStartTick = locals.vault.claim.windowStartTick;
            locals.logger._type = QPQV_LOG_CLAIM_REPLACED;
        }
        else
        {
            locals.claim.windowStartTick = qpi.tick();
            state.mut().openClaims += 1;
            locals.logger._type = QPQV_LOG_CLAIM_OPENED;
        }
        locals.vault.claim = locals.claim;
        locals.vault.hasClaim = true;
        if (locals.fromPin)
        {
            locals.vault.hasPin = false;
        }
        state.mut().vaults.set(input.vaultId, locals.vault);

        // Consume the commit and return its deposit to whoever made it.
        if (!locals.fromPin)
        {
            state.mut().commits.removeByKey(locals.commitHash);
            state.mut().commits.cleanupIfNeeded();
        }
        state.mut().totalCommitDeposits -= locals.info.deposit;
        if (locals.info.deposit > 0)
        {
            if (qpi.transfer(locals.info.committer, (sint64)locals.info.deposit) < 0)
            {
                // Committer is a contract that cannot receive right now: keep the books straight.
                state.mut().feePool += locals.info.deposit;
                state.mut().totalForfeited += locals.info.deposit;
            }
        }

        output.finalizeTick = locals.claim.windowStartTick + locals.vault.delayTicks;
        locals.logger.code = QPQV_SUCCESS;
        LOG_INFO(locals.logger);
    }

    // 5. Finalize: anyone may call once the window has passed. Any reward is refunded.
    struct Finalize_input
    {
        id vaultId;
    };
    struct Finalize_output
    {
        uint8 returnCode;
        uint64 paid;
        uint64 remainingBalance;
        bit closed;
    };
    struct Finalize_locals
    {
        Vault vault;
        Claim claim;
        Logger logger;
        CommitInfo released;
        sint64 transferResult;
    };

    PUBLIC_PROCEDURE_WITH_LOCALS(Finalize)
    {
        locals.logger._contractIndex = SELF_INDEX;
        locals.logger.vaultId = input.vaultId;

        if (qpi.invocationReward() > 0)
        {
            qpi.transfer(qpi.invocator(), qpi.invocationReward());
        }

        if (!state.get().vaults.get(input.vaultId, locals.vault))
        {
            output.returnCode = QPQV_ERR_VAULT_NOT_FOUND;
        }
        else if (!locals.vault.hasClaim)
        {
            output.returnCode = QPQV_ERR_NO_CLAIM;
        }
        else if (qpi.tick() < locals.vault.claim.windowStartTick + locals.vault.delayTicks)
        {
            output.returnCode = QPQV_ERR_WINDOW_OPEN;
        }
        else
        {
            output.returnCode = QPQV_SUCCESS;
        }

        if (output.returnCode != QPQV_SUCCESS)
        {
            locals.logger._type = QPQV_LOG_FAILURE;
            locals.logger.code = output.returnCode;
            LOG_INFO(locals.logger);
            return;
        }

        locals.claim = locals.vault.claim;

        // Reveal guarantees: nextLock == NULL_ID implies a destination that is neither NULL_ID nor SELF.
        if (locals.claim.nextLock == NULL_ID)
        {
            output.paid = locals.vault.balance;   // closing: everything goes out
            output.closed = true;
        }
        else if (locals.claim.destination == NULL_ID || locals.claim.destination == SELF)
        {
            output.paid = 0;                      // rotation or settings change; SELF means keep it here
            output.closed = false;
        }
        else
        {
            output.paid = locals.claim.amount;
            if (output.paid > locals.vault.balance)
            {
                output.paid = locals.vault.balance;
            }
            output.closed = false;
        }

        if (output.paid > 0)
        {
            locals.transferResult = qpi.transfer(locals.claim.destination, (sint64)output.paid);
            if (locals.transferResult < 0)
            {
                // Destination refused the QU (for example a contract in an error state, not yet
                // constructed or destroyed). Nothing moved: leave balance and claim untouched so
                // Finalize can be retried, or the guardian can cancel.
                output.returnCode = QPQV_ERR_TRANSFER_FAILED;
                output.paid = 0;
                output.closed = false;
                locals.logger._type = QPQV_LOG_FAILURE;
                locals.logger.code = output.returnCode;
                LOG_INFO(locals.logger);
                return;
            }
        }

        locals.vault.balance -= output.paid;
        state.mut().totalLocked -= output.paid;
        state.mut().openClaims -= 1;

        // The lock changes (or the vault closes): a pin for the old lock is useless, release it.
        if (locals.vault.hasPin)
        {
            locals.released = locals.vault.pinnedCommit;
            locals.vault.hasPin = false;
            state.mut().totalCommitDeposits -= locals.released.deposit;
            if (locals.released.deposit > 0
                && qpi.transfer(locals.released.committer, (sint64)locals.released.deposit) < 0)
            {
                state.mut().feePool += locals.released.deposit;
                state.mut().totalForfeited += locals.released.deposit;
            }
        }

        if (output.closed)
        {
            state.mut().vaults.removeByKey(input.vaultId);
            state.mut().vaults.cleanupIfNeeded();
            output.remainingBalance = 0;
            locals.logger._type = QPQV_LOG_CLOSED;
        }
        else
        {
            locals.vault.lock = locals.claim.nextLock;
            locals.vault.secretSeenTick = 0;
            locals.vault.hasClaim = false;
            if (locals.claim.newDelayTicks != 0)
            {
                if (locals.claim.newDelayTicks < QPQV_MIN_DELAY_TICKS)
                {
                    locals.vault.delayTicks = QPQV_MIN_DELAY_TICKS;
                }
                else if (locals.claim.newDelayTicks > QPQV_MAX_DELAY_TICKS)
                {
                    locals.vault.delayTicks = QPQV_MAX_DELAY_TICKS;
                }
                else
                {
                    locals.vault.delayTicks = (uint32)locals.claim.newDelayTicks;
                }
            }
            // Guardian replacement: both set (new guardian) or both NULL (remove).
            if (locals.claim.guardianAction == 1
                && (locals.claim.nextCancelLock == NULL_ID) == (locals.claim.nextBackupLock == NULL_ID))
            {
                locals.vault.cancelLock = locals.claim.nextCancelLock;
                locals.vault.backupLock = locals.claim.nextBackupLock;
            }
            locals.vault.sequence += 1;
            state.mut().vaults.set(input.vaultId, locals.vault);
            output.remainingBalance = locals.vault.balance;
            locals.logger._type = QPQV_LOG_FINALIZED;
        }

        locals.logger.destination = locals.claim.destination;
        locals.logger.amount = output.paid;
        locals.logger.code = QPQV_SUCCESS;
        LOG_INFO(locals.logger);
    }

    // 6. Cancel: guardian veto. Kills any open claim and moves the vault to the
    //    guardian backup lock. No caller-chosen parameters besides the secret,
    //    so a copied or front-run Cancel has exactly the same effect.
    //    Reward >= QPQV_CANCEL_FEE, excess refunded.
    struct Cancel_input
    {
        id vaultId;
        id cancelSecret;
    };
    struct Cancel_output
    {
        uint8 returnCode;
        bit claimRemoved;
    };
    struct Cancel_locals
    {
        Vault vault;
        CommitInfo released;
        Logger logger;
    };

    PUBLIC_PROCEDURE_WITH_LOCALS(Cancel)
    {
        locals.logger._contractIndex = SELF_INDEX;
        locals.logger.vaultId = input.vaultId;

        if (qpi.invocationReward() < (sint64)QPQV_CANCEL_FEE)
        {
            output.returnCode = QPQV_ERR_INSUFFICIENT_FEE;
        }
        else if (!state.get().vaults.get(input.vaultId, locals.vault))
        {
            output.returnCode = QPQV_ERR_VAULT_NOT_FOUND;
        }
        else if (locals.vault.cancelLock == NULL_ID)
        {
            output.returnCode = QPQV_ERR_NO_GUARDIAN;
        }
        else if (qpi.K12(input.cancelSecret) != locals.vault.cancelLock)
        {
            output.returnCode = QPQV_ERR_WRONG_SECRET;
        }
        else
        {
            output.returnCode = QPQV_SUCCESS;
        }

        if (output.returnCode != QPQV_SUCCESS)
        {
            if (qpi.invocationReward() > 0)
            {
                qpi.transfer(qpi.invocator(), qpi.invocationReward());
            }
            locals.logger._type = QPQV_LOG_FAILURE;
            locals.logger.code = output.returnCode;
            LOG_INFO(locals.logger);
            return;
        }

        if (qpi.invocationReward() > (sint64)QPQV_CANCEL_FEE)
        {
            qpi.transfer(qpi.invocator(), qpi.invocationReward() - (sint64)QPQV_CANCEL_FEE);
        }
        state.mut().feePool += QPQV_CANCEL_FEE;
        state.mut().totalFeesEarned += QPQV_CANCEL_FEE;

        output.claimRemoved = locals.vault.hasClaim;
        if (locals.vault.hasClaim)
        {
            state.mut().openClaims -= 1;
        }
        locals.vault.hasClaim = false;
        if (locals.vault.hasPin)
        {
            locals.released = locals.vault.pinnedCommit;
            locals.vault.hasPin = false;
            state.mut().totalCommitDeposits -= locals.released.deposit;
            if (locals.released.deposit > 0
                && qpi.transfer(locals.released.committer, (sint64)locals.released.deposit) < 0)
            {
                state.mut().feePool += locals.released.deposit;
                state.mut().totalForfeited += locals.released.deposit;
            }
        }
        locals.vault.lock = locals.vault.backupLock;
        locals.vault.secretSeenTick = 0;
        locals.vault.cancelLock = NULL_ID;
        locals.vault.backupLock = NULL_ID;
        locals.vault.cancelCount += 1;
        state.mut().vaults.set(input.vaultId, locals.vault);

        locals.logger._type = QPQV_LOG_CANCELLED;
        locals.logger.code = QPQV_SUCCESS;
        LOG_INFO(locals.logger);
    }

    // ------------------------------------------------------------------
    // Registration
    // ------------------------------------------------------------------
    REGISTER_USER_FUNCTIONS_AND_PROCEDURES()
    {
        REGISTER_USER_FUNCTION(GetVault, 1);
        REGISTER_USER_FUNCTION(GetCommit, 2);
        REGISTER_USER_FUNCTION(ComputeCommitHash, 3);
        REGISTER_USER_FUNCTION(GetInfo, 4);

        REGISTER_USER_PROCEDURE(CreateVault, 1);
        REGISTER_USER_PROCEDURE(Deposit, 2);
        REGISTER_USER_PROCEDURE(Commit, 3);
        REGISTER_USER_PROCEDURE(Reveal, 4);
        REGISTER_USER_PROCEDURE(Finalize, 5);
        REGISTER_USER_PROCEDURE(Cancel, 6);
    }

    // ------------------------------------------------------------------
    // System procedures
    // ------------------------------------------------------------------
    INITIALIZE()
    {
    }

    // QU that reach the contract outside its own procedures.
    //   - Invocation rewards of QPQV procedures (procedureTransaction, or a call from another
    //     contract) also arrive here: the procedure itself books or refunds them, so skip.
    //   - A plain transfer sent here by mistake (standardTransaction) is sent straight back,
    //     as QX does. Sending QU to the contract address never opens or funds a vault.
    //   - Anything else (a transfer from another contract, a donation, dividends, an IPO
    //     refund), or a return that fails, is booked to the fee pool so the books stay exact.
    //     Core forbids transfers to contracts inside this callback, so contract senders
    //     cannot be refunded here.
    POST_INCOMING_TRANSFER()
    {
        if (input.type == TransferType::procedureTransaction
            || input.type == TransferType::procedureInvocationByOtherContract)
        {
            return;
        }
        if (input.type == TransferType::standardTransaction
            && qpi.transfer(input.sourceId, input.amount) >= 0)
        {
            state.mut().totalReturnedTransfers += input.amount;
            return;
        }
        state.mut().feePool += input.amount;
        state.mut().totalUnsolicitedIncome += input.amount;
    }

    struct END_EPOCH_locals
    {
        CommitInfo info;
        sint64 index;
        uint64 toBurn;
        uint64 perShare;
        uint64 toDistribute;
    };

    END_EPOCH_WITH_LOCALS()
    {
        // Prune expired, never revealed commits. Their deposits are forfeited.
        locals.index = state.get().commits.nextElementIndex(NULL_INDEX);
        while (locals.index != NULL_INDEX)
        {
            locals.info = state.get().commits.value(locals.index);
            if (qpi.tick() > locals.info.tick + QPQV_COMMIT_EXPIRY_TICKS)
            {
                state.mut().commits.removeByIndex(locals.index);
                state.mut().totalCommitDeposits -= locals.info.deposit;
                state.mut().feePool += locals.info.deposit;
                state.mut().totalForfeited += locals.info.deposit;
            }
            locals.index = state.get().commits.nextElementIndex(locals.index);
        }
        state.mut().commits.cleanupIfNeeded();

        // Fees: burn a share into the execution fee reserve, pay the rest as dividends.
        if (state.get().feePool > 0)
        {
            locals.toBurn = div(state.get().feePool * QPQV_BURN_PERCENT, 100ULL);
            if (locals.toBurn > 0 && qpi.burn((sint64)locals.toBurn) >= 0)
            {
                state.mut().feePool -= locals.toBurn;
                state.mut().totalBurned += locals.toBurn;
            }

            locals.perShare = div(state.get().feePool, (uint64)NUMBER_OF_COMPUTORS);
            if (locals.perShare > 0 && qpi.distributeDividends((sint64)locals.perShare))
            {
                locals.toDistribute = locals.perShare * NUMBER_OF_COMPUTORS;
                state.mut().feePool -= locals.toDistribute;
                state.mut().totalDividends += locals.toDistribute;
            }
        }
    }
};
