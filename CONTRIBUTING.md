# Contributing to Planck

Thanks for helping. Planck is small on purpose: a DNS ad blocker and travel hotspot that fits on a thumb-sized board, with no cloud and no accounts. These notes say what gets merged quickly and what needs a conversation first.

## Before you start

- **Bugs and performance:** open a pull request straight away. Fixes with a unit test that fails before and passes after are the easiest to merge.
- **New features:** open an issue first and describe the problem it solves. A short "would you take this?" saves you building something that doesn't fit.
- **One change per pull request.** Small, focused PRs get reviewed and merged faster.
- **Security problems:** report them privately (see [SECURITY.md](SECURITY.md)), not in an issue.

## What fits

- **It has to run on the board.** The target is the Seeed Studio XIAO ESP32S3 (or XIAO ESP32S3 Sense): 8 MB PSRAM, ~110+ KB of free internal RAM (with TLS and caches in PSRAM), one 2.4 GHz radio. Keep large buffers in PSRAM and DNS on its fast path.
- **Nothing leaves the device without a conversation first.** Today Planck only talks to the upstream DNS resolvers, the blocklist URLs and the captive-portal check (`connectivitycheck.gstatic.com`). Say so in the README if that changes.
- **Fewer settings, not more.** If something can just work, prefer that to a new option.

## Code

- **Match the style.** Comment the non-obvious *why*, in plain English.
- **Keep logic testable.** Pure logic (parsing, matching, packet building) lives in header-only helpers in `include/` so it can be tested on your computer. Add tests to `test/test_native/test_main.cpp` and run them before you push (compiled with `-Wall -Wextra -fsanitize=address,undefined`):

  ```bash
  pio test -e native
  ```

- **Build the firmware** with your own `include/config.h` (copied from `config.example.h`):

  ```bash
  pio run
  ```

- **Never commit `include/config.h`.** It holds your Wi-Fi password and is git-ignored. The web flasher image must come from `./scripts/build_web_flasher.sh`, which builds from `config.example.h` and refuses to write an image containing values from your `config.h`.
- **Test on hardware when you touch networking.** CI can't run the DNS server, Wi-Fi modes or dashboard. Say in the PR what you checked on a board.

CI runs the unit tests and builds the firmware and flasher image on every pull request.
