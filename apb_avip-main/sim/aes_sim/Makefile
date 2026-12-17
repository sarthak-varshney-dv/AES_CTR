# Use Questa on Windows and Synopsys VCS on Linux.
ifeq ($(OS),Windows_NT)

TEST ?= aes_nist_ctr_test
UVM_VERBOSITY ?= UVM_MEDIUM

.PHONY: compile simulate

compile:
	vlib work
	vlog -sv -f aes_compile.f

simulate: compile
	vsim -c work.aes_hdl_top work.aes_hvl_top \
	  +UVM_TESTNAME=$(TEST) +UVM_VERBOSITY=$(UVM_VERBOSITY) \
	  -do "log -r /*; run -all; quit -f"

else

include Makefile.vcs

endif
