# AES APB AVIP integration

This testbench connects the APB AVIP master BFM directly to
`aes_crypto_accel_top`. The AES DUT drives `PREADY`, `PRDATA`, and `PSLVERR`;
the APB AVIP slave BFM is not instantiated.

There is one test sequence: `aes_nist_ctr_seq`, defined in `aes_test_pkg.sv`
and run by `aes_nist_ctr_test`. It uses the AVIP's `apb_master_agent`,
`apb_master_tx`, and `apb_master_base_seq` to load the AES key and IV, submit
two consecutive NIST SP 800-38A F.5.1 CTR plaintext blocks, poll for results,
read ciphertext, and compare all eight words with the known answers. The
sequence also checks key readback protection, ciphertext consumption, and the
11-cycle counter result.

`aes_ref_model.sv` contains the independent AES-128/CTR reference model copied
from the teammate testbench. `aes_scoreboard.sv` subscribes to the AVIP master
monitor, predicts each accepted `PT_PUSH`, and compares returned ciphertext
words. The model runs its FIPS-197 and NIST known-answer self-check at
simulation start. This first scoreboard covers the current full-word NIST
flow; it does not yet model the full register map, security policy, FIFO
back-pressure, or reset recovery.

The HDL top generates a 100 MHz APB clock and a 200 MHz crypto clock, with
separate resets for the two domains. The APB protection enum in
`apb_avip-main/src/globals/apb_global_pkg.sv` follows the APB `PPROT[2:0]`
ordering expected by the AES privilege check.
The AVIP master coverage's `PSELX` bin is set to the legal `SLAVE_0` enum
value for this one-slave setup; the prior range included enum value zero,
which VCS rejects as illegal.

## Suggested next additions

1. Extend the scoreboard to predict status, control readback, `PSLVERR`, and
   byte-strobe register updates.
2. Add reset notifications so its predicted key, IV, and pending block state
   follows independent APB and crypto resets.
3. Add tests incrementally for security, FIFO full/back-pressure, zeroize,
   reset recovery, and clock-ratio behavior; keep the current NIST test as the
   initial smoke test.
4. Add an end-of-test error condition if any predicted block remains unread.

## Synopsys VCS on Linux

Copy the project while preserving its directory structure. Source your
Synopsys VCS setup script, then from the project root run:

```sh
cd apb_avip-main/sim/aes_sim
make run
```

On Linux, the top-level `Makefile` selects the VCS rules from `Makefile.vcs`.
The compile file list uses paths relative to `apb_avip-main/sim/aes_sim`, so
run make from that directory. To compile separately and then launch:

```sh
make compile
./simv +UVM_TESTNAME=aes_nist_ctr_test +UVM_VERBOSITY=UVM_MEDIUM -l vcs_run.log
```

To change UVM verbosity, for example:

```sh
make run UVM_VERBOSITY=UVM_HIGH
```

Compilation writes `vcs_compile.log`; the make run target writes
`vcs_run.log`. The direct `./simv` command prints to the terminal unless
`-l vcs_run.log` is added. The VCS makefile uses `-ntb_opts uvm-1.2`, applies
a global `1ns/1ps` timescale to avoid mixed-timescale compilation errors, and
uses the same `aes_compile.f` source list as the Questa setup.

## QuestaSim on Windows

On Windows, compile with `compile_aes.bat` and run with `run_aes.bat`. If GNU
make is installed, use `make compile` and `make simulate`; verbosity can be
changed with `make simulate TEST=aes_nist_ctr_test UVM_VERBOSITY=UVM_HIGH`.
