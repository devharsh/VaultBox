# VaultBox extension

This folder extends the VaultBox paper ([SciSec 2023](https://doi.org/10.1007/978-3-031-45933-7_24)). It holds a draft paper, the patch for the library, the test programs, and the data. The draft has not been peer reviewed.

## Main results

- **Session key.** The published schedule keeps the session key in memory until the buffer is sent. An intruder in the middle of a session used it to rewrite an unsent line without an alert in 1,000 of 1,000 trials. With one key per purpose, all 1,000 trials raised an alert.
- **Changed symbols.** One changed symbol stops the published receiver. The patched receiver raises an alert, drops the symbol, and goes on. With 23 of 90 symbols changed, it read 99.3% of the lines.
- **Loss.** For 10 lines and 90 symbols, plain repetition recovers more sessions than the code. At 25% loss, the code over three copies needs fewer symbols than repetition only from 300 lines on.

## Files

| Path | Content |
|---|---|
| `paper/vaultbox-extension.latex` | Manuscript, with `vaultbox-extension.bib` and the compiled PDF |
| `paper/figures/` | Figures; `key_schedule.drawio` is the source of Figure 1 |
| `published/VaultBox/` | The library as published, commit `b8c4012` |
| `patch/vaultbox_fixes.patch` | Changes to `lib.cpp`, `lib.hpp`, and `test.cpp` |
| `tests/` | `attack.cpp`, `tamper.cpp`, `loss.cpp`, and `reproduce.sh` |
| `data/` | Results of the tests |
| `analysis.ipynb` | Rebuilds the tables and Figures 2 and 3 from `data/` |

## The patch

Release 2.0.0 of the library contains the patch. The published code that the paper tests is commit `b8c4012`, which has the same library files as release 1.0.0. A copy is in `published/`.

The patch changes the keys and the symbol format. Sender and receiver must both use it, and a patched receiver cannot read data from an unpatched sender. The calling program must also derive one key per purpose with `sessionKey()`, as `VaultBox/test.cpp` does.

## Repeat the tests

    extension/tests/reproduce.sh 100
    extension/tests/reproduce.sh 100 current

The first command builds the published and the patched library from `published/` and `patch/` in a temporary folder and runs the tests with both. The second one tests the library in `VaultBox/` in place of the patched copy. It needs bash, perl, patch, a C++17 compiler, and Crypto++. The number is the count of sessions for each case.

## Build the paper

    cd extension/paper
    latexmk -pdf vaultbox-extension.latex

## Limits

Losses and changes are simulated and independent. The tests show that the listed attacks raise an alert. They are not a security proof.
