# Diagnosing the official-harness crash (commit 9d6c9ea)

## What happened

- **Run 47958219139** (qubic/core `24a7042`, MSVC, official GoogleTest harness): `ReviewF9PinnedCommitsCannotFillCommitTable` printed `commits left after expiry: 0 / 65536`, then stopped with `SEH exception 0xc0000005` (access violation).
- **Commit `e501e39`** changed only that test:
  - it stopped keeping 65,536 preimages in a `std::vector`;
  - it lowered the attacker's balance from 10^16 to 10^13 QU;
  - it added step markers.
- **Run 47963472900:** all 36 tests passed. The contract didn't change.

So the crash went away, but nobody knows which change removed it, or what actually faulted.

## Step 1: find which ingredient matters

`test/contract_qpqv_crashdiag.cpp` adds a suite, `ContractQPQVCrashDiag`, where each test changes one thing:

| Variant | Vector of 65,536 preimages | Balance 10^16 | getVault on attacker vault | Answers |
|---|---|---|---|---|
| D0_ReproOriginal | yes | yes | yes | Does the original still crash? If not, the crash is intermittent (heap-layout dependent) and needs repeats |
| D1_VectorOnly | yes | no | yes | Is the vector enough? |
| D2_VectorReserved | yes, `reserve()`d first | no | yes | Is it the vector's *reallocation*? |
| D3_BalanceOnly | no | yes | yes | Is the balance above `MAX_AMOUNT` enough? |
| D4_OriginalNoGetVault | yes | yes | no | Does the crash need `getVault` (PRIMEQUBIC's passing check never called it)? |
| D5_VectorNoContract | yes, no QPQV calls at all | — | — | Is it the test code or compiler alone, not the contract? |

Run **each variant in its own process**, several times, so a crash or heap damage in one can't affect another:

```powershell
$exe = Get-ChildItem -Recurse -Filter test.exe | Where-Object { $_.FullName -match 'Release' } | Select-Object -First 1
foreach ($t in 'D0_ReproOriginal','D1_VectorOnly','D2_VectorReserved','D3_BalanceOnly','D4_OriginalNoGetVault','D5_VectorNoContract') {
  & $exe.FullName --gtest_filter="ContractQPQVCrashDiag.$t" --gtest_repeat=5
  Write-Host "$t exit=$LASTEXITCODE"
}
```

To include the file in the official harness, add `contract_qpqv_crashdiag.cpp` to `test/CMakeLists.txt` and `test/test.vcxproj`, next to the other QPQV test files.

## Step 2: see what actually faulted

Which variant crashes tells you *what* to look at, not *why*. To confirm a cause, capture the faulting instruction and the stack. `cdb` comes with the Debugging Tools for Windows in the Windows SDK, if the runner has it installed:

```powershell
$cdb = "C:\Program Files (x86)\Windows Kits\10\Debuggers\x64\cdb.exe"
& $cdb -g -G -c ".lines; !analyze -v; .ecxr; r; u @rip L4; kb 40; q" `
  $exe.FullName --gtest_filter=ContractQPQVCrashDiag.D0_ReproOriginal --gtest_catch_exceptions=0
```

`--gtest_catch_exceptions=0` lets the debugger see the exception before GoogleTest swallows it. A PDB for the Release build makes the stack readable.

How to read the result:

| Faulting instruction and address | Likely cause |
|---|---|
| An aligned vector load or store (`vmovdqa`, `vmovaps`, `vmovntdq`) on an address that isn't a multiple of 32 | **Alignment:** something with an `m256i` sits at a misaligned address |
| A read near address 0, inside `copyMem` called from `callFunction` | **Contract in an error state:** the function returned early and the harness copied from an unset output buffer |
| Inside the heap (`ntdll!Rtl*Heap*`), or at the vector's destructor | **Heap damage:** look for a write past a buffer earlier in the test |
| Inside spectrum or energy code | **The 10^16 balance** |

A heap checker gives a second opinion: build with MSVC's `/fsanitize=address`, or turn on full page heap for `test.exe` with `gflags /p /enable test.exe /full`. Either one stops at the first bad write instead of a later crash.

## What "confirmed" means here

The cause counts as confirmed when both of these hold:

1. exactly the variants that contain one ingredient crash (repeatably, across `--gtest_repeat`), and
2. the debugger shows a faulting instruction that this ingredient explains.

Until then, the precautions in the README stand: no large containers of `m256i`-aligned structs in tests, and balances at or below `MAX_AMOUNT`.

## Result (run 47969946512)

**Cause: the 10^16 test balance.** It overflows core's `entityCategoryPopulations[48]` statistics array and corrupts the `spectrumDigests` pointer, which `deinitSpectrum` then frees.

- **Step 1:** D0, D3 and D4 crash 5/5; D1, D2 and D5 pass 5/5. So the vector and `getVault` are both cleared.
- **Step 2:** in all three `cdb` runs, the crash is heap corruption in `ntdll!RtlFreeHeap` ← `deinitSpectrum` (`spectrum.h:565`) ← `~ContractTesting`. The balance explains that faulting point (see the README for the mechanism).

The array layout is inferred from the declaration order, not dumped yet. The mock now fails any test whose balance goes above `MAX_SUPPLY`, and it reproduces the same pattern: D0, D3 and D4 fail; D1, D2 and D5 pass. So when `scripts/run_crashdiag.sh` runs D0, D3 and D4, it is *expected* to report them as failing.
