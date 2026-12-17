`ifndef AES_TEST_PKG_SV
`define AES_TEST_PKG_SV

package aes_test_pkg;
  import uvm_pkg::*;
  `include "uvm_macros.svh"
  import aes_ref_pkg::*;
  import apb_global_pkg::*;
  import apb_master_pkg::*;
  import apb_master_seq_pkg::*;

  localparam bit [6:0] AES_ADDR_CTRL   = 7'h00;
  localparam bit [6:0] AES_ADDR_STATUS = 7'h04;
  localparam bit [6:0] AES_ADDR_KEY0   = 7'h10;
  localparam bit [6:0] AES_ADDR_IV0    = 7'h20;
  localparam bit [6:0] AES_ADDR_PT0    = 7'h30;
  localparam bit [6:0] AES_ADDR_CT0    = 7'h40;
  localparam bit [6:0] AES_ADDR_CYCLES = 7'h50;

  `include "aes_scoreboard.sv"

// Derive AES sequences from the AVIP's existing master sequence base
  // and send the AVIP's existing apb_master_tx items.
  class aes_apb_base_seq extends apb_master_base_seq;
    `uvm_object_utils(aes_apb_base_seq)

    function new(string name = "aes_apb_base_seq");
      super.new(name);
    endfunction

    task automatic transfer(
      input  bit               is_write,
      input  bit [6:0]         addr,
      input  bit [31:0]        write_data,
      input  bit [3:0]         strobe,
      input  protection_type_e protection,
      output bit [31:0]        read_data,
      output slave_error_e     response_error
    );
      apb_master_tx tr;
      tr = apb_master_tx::type_id::create("tr");
      start_item(tr);
      tr.apb_master_agent_cfg_h = p_sequencer.apb_master_agent_cfg_h;
      tr.pselx = SLAVE_0;
      tr.paddr = addr;
      tr.pwrite = is_write ? WRITE : READ;
      tr.transfer_size = BIT_32;
      tr.pwdata = write_data;
      tr.pstrb = is_write ? strobe : 4'b0000;
      tr.pprot = protection;
      tr.cont_write_read = 1'b0;
      finish_item(tr);
      read_data = tr.prdata;
      response_error = tr.pslverr;
    endtask

    task automatic write32(
      input bit [6:0] addr,
      input bit [31:0] data,
      input protection_type_e protection = PRIVILEGED_SECURE_DATA
    );
      bit [31:0] ignored_data;
      slave_error_e response_error;
      transfer(1'b1, addr, data, 4'hF, protection, ignored_data, response_error);
      if (response_error != NO_ERROR)
        `uvm_error("AES_APB_WRITE", $sformatf("Write to 0x%02h returned PSLVERR", addr))
    endtask

    task automatic read32(
      input bit [6:0] addr,
      output bit [31:0] data,
      input protection_type_e protection = PRIVILEGED_SECURE_DATA
    );
      slave_error_e response_error;
      transfer(1'b0, addr, 32'd0, 4'b0000, protection, data, response_error);
      if (response_error != NO_ERROR)
        `uvm_error("AES_APB_READ", $sformatf("Read from 0x%02h returned PSLVERR", addr))
    endtask

    task automatic check_word(
      input bit [31:0] actual,
      input bit [31:0] expected,
      input string label
    );
      if (actual !== expected)
        `uvm_error("AES_DATA_CHECK", $sformatf("%s: got 0x%08h, expected 0x%08h", label, actual, expected))
      else
        `uvm_info("AES_DATA_CHECK", $sformatf("%s matched: 0x%08h", label, actual), UVM_LOW)
    endtask
  endclass

  class aes_nist_ctr_seq extends aes_apb_base_seq;
    `uvm_object_utils(aes_nist_ctr_seq)

    function new(string name = "aes_nist_ctr_seq");
      super.new(name);
    endfunction

    virtual task body();
      bit [31:0] status;
      bit [31:0] observed;
      bit [31:0] cycles;
      bit ready;
      bit result_ready;
      bit ct_ready;
      bit count_ready;
      bit [31:0] key_words[4];
      bit [31:0] iv_words[4];
      bit [31:0] pt_words[4];
      bit [31:0] ct_words[4];
      bit [31:0] pt_next_words[4];
      bit [31:0] ct_next_words[4];

      super.body();
      key_words[0] = 32'h2B7E_1516;
      key_words[1] = 32'h28AE_D2A6;
      key_words[2] = 32'hABF7_1588;
      key_words[3] = 32'h09CF_4F3C;
      iv_words[0]  = 32'hF0F1_F2F3;
      iv_words[1]  = 32'hF4F5_F6F7;
      iv_words[2]  = 32'hF8F9_FAFB;
      iv_words[3]  = 32'hFCFD_FEFF;
      pt_words[0]  = 32'h6BC1_BEE2;
      pt_words[1]  = 32'h2E40_9F96;
      pt_words[2]  = 32'hE93D_7E11;
      pt_words[3]  = 32'h7393_172A;
      ct_words[0]  = 32'h874D_6191;
      ct_words[1]  = 32'hB620_E326;
      ct_words[2]  = 32'h1BEF_6864;
      ct_words[3]  = 32'h990D_B6CE;
      pt_next_words[0] = 32'hAE2D_8A57;
      pt_next_words[1] = 32'h1E03_AC9C;
      pt_next_words[2] = 32'h9EB7_6FAC;
      pt_next_words[3] = 32'h45AF_8E51;
      ct_next_words[0] = 32'h9806_F66B;
      ct_next_words[1] = 32'h7970_FDFF;
      ct_next_words[2] = 32'h8617_187B;
      ct_next_words[3] = 32'hB9FF_FDFF;

      read32(AES_ADDR_STATUS, status);
      if (status[0] || status[1] || !status[3])
        `uvm_error("AES_RESET_STATE", $sformatf("Unexpected status after reset: 0x%08h", status))

      for (int i = 0; i < 4; i++)
        write32(AES_ADDR_KEY0 + 4*i, key_words[i]);
      for (int i = 0; i < 4; i++) begin
        read32(AES_ADDR_KEY0 + 4*i, observed);
        check_word(observed, 32'd0, $sformatf("KEY%0d read-as-zero", i));
      end
      write32(AES_ADDR_CTRL, 32'h0000_0001); // KEY_LOAD

      ready = 1'b0;
      for (int i = 0; i < 30; i++) begin
        read32(AES_ADDR_STATUS, status);
        if (status[1]) begin
          ready = 1'b1;
          break;
        end
      end
      if (!ready)
        `uvm_fatal("AES_KEY_TIMEOUT", "KEY_READY did not assert")

      for (int i = 0; i < 4; i++)
        write32(AES_ADDR_IV0 + 4*i, iv_words[i]);
      write32(AES_ADDR_CTRL, 32'h0000_0002); // IV_LOAD
      for (int i = 0; i < 4; i++)
        write32(AES_ADDR_PT0 + 4*i, pt_words[i]);
      for (int i = 0; i < 4; i++) begin
        read32(AES_ADDR_PT0 + 4*i, observed);
        check_word(observed, pt_words[i], $sformatf("PT%0d staging", i));
      end
      write32(AES_ADDR_CTRL, 32'h0000_0004); // PT_PUSH

      result_ready = 1'b0;
      for (int i = 0; i < 50; i++) begin
        read32(AES_ADDR_STATUS, status);
        if (!status[3]) begin
          result_ready = 1'b1;
          break;
        end
      end
      if (!result_ready)
        `uvm_fatal("AES_RESULT_TIMEOUT", "Ciphertext did not reach the RX FIFO")

      // RX_FIFO_EMPTY can fall before register_bank has copied the FIFO
      // word into CT shadow storage. Poll CT0 until that copy is visible.
      ct_ready = 1'b0;
      for (int i = 0; i < 12; i++) begin
        read32(AES_ADDR_CT0, observed);
        if (observed == ct_words[0]) begin
          ct_ready = 1'b1;
          break;
        end
      end
      if (!ct_ready)
        `uvm_fatal("AES_CT_TIMEOUT", "CT shadow did not become valid")

      for (int i = 0; i < 4; i++) begin
        read32(AES_ADDR_CT0 + 4*i, observed);
        check_word(observed, ct_words[i], $sformatf("NIST CTR ciphertext word %0d", i));
      end
      read32(AES_ADDR_CT0, observed);
      check_word(observed, 32'd0, "CT read-after-consume gating");

      // Keep the key and IV context; CTR must advance the counter for
      // the second block without another IV_LOAD.
      for (int i = 0; i < 4; i++)
        write32(AES_ADDR_PT0 + 4*i, pt_next_words[i]);
      write32(AES_ADDR_CTRL, 32'h0000_0004); // second PT_PUSH
      result_ready = 1'b0;
      for (int i = 0; i < 50; i++) begin
        read32(AES_ADDR_STATUS, status);
        if (!status[3]) begin
          result_ready = 1'b1;
          break;
        end
      end
      if (!result_ready)
        `uvm_fatal("AES_RESULT_TIMEOUT", "Second CTR block did not reach the RX FIFO")
      ct_ready = 1'b0;
      for (int i = 0; i < 12; i++) begin
        read32(AES_ADDR_CT0, observed);
        if (observed == ct_next_words[0]) begin
          ct_ready = 1'b1;
          break;
        end
      end
      if (!ct_ready)
        `uvm_fatal("AES_CT_TIMEOUT", "Second block CT shadow did not become valid")
      for (int i = 0; i < 4; i++) begin
        read32(AES_ADDR_CT0 + 4*i, observed);
        check_word(observed, ct_next_words[i], $sformatf("NIST CTR second block word %0d", i));
      end
      read32(AES_ADDR_CT0, observed);
      check_word(observed, 32'd0, "second CT read-after-consume gating");

      count_ready = 1'b0;
      cycles = 32'd0;
      for (int i = 0; i < 12; i++) begin
        read32(AES_ADDR_CYCLES, cycles);
        if (cycles == 32'd11) begin
          count_ready = 1'b1;
          break;
        end
      end
      if (!count_ready)
        `uvm_error("AES_CYCLE_COUNT", $sformatf("Expected 11 crypto cycles, got %0d", cycles))
      else
        `uvm_info("AES_CYCLE_COUNT", "Constant-time cycle count matched 11", UVM_LOW)
    endtask
  endclass

  class aes_master_env extends uvm_env;
    `uvm_component_utils(aes_master_env)
    apb_master_agent master_agent;
    aes_scoreboard scoreboard;

    function new(string name = "aes_master_env", uvm_component parent = null);
      super.new(name, parent);
    endfunction

    virtual function void build_phase(uvm_phase phase);
      super.build_phase(phase);
      master_agent = apb_master_agent::type_id::create("master_agent", this);
      scoreboard = aes_scoreboard::type_id::create("scoreboard", this);
    endfunction

    virtual function void connect_phase(uvm_phase phase);
      super.connect_phase(phase);
      master_agent.apb_master_mon_proxy_h.apb_master_analysis_port.connect(scoreboard.analysis_export);
    endfunction
  endclass

  class aes_nist_ctr_test extends uvm_test;
    `uvm_component_utils(aes_nist_ctr_test)
    aes_master_env env;
    apb_master_agent_config master_cfg;

    function new(string name = "aes_nist_ctr_test", uvm_component parent = null);
      super.new(name, parent);
    endfunction

    virtual function void build_phase(uvm_phase phase);
      super.build_phase(phase);
      master_cfg = apb_master_agent_config::type_id::create("master_cfg");
      master_cfg.is_active = UVM_ACTIVE;
      master_cfg.no_of_slaves = NO_OF_SLAVES;
      master_cfg.has_coverage = 1'b1;
      master_cfg.master_min_addr_range(0, 0);
      master_cfg.master_max_addr_range(0, 7'h50);
      uvm_config_db#(apb_master_agent_config)::set(
        this, "env.master_agent", "apb_master_agent_config", master_cfg);
      env = aes_master_env::type_id::create("env", this);
    endfunction

    virtual task run_phase(uvm_phase phase);
      aes_nist_ctr_seq nist_seq;

      phase.raise_objection(this);
      nist_seq = aes_nist_ctr_seq::type_id::create("nist_seq");
      nist_seq.start(env.master_agent.apb_master_seqr_h);
      phase.drop_objection(this);
    endtask
  endclass
endpackage

`endif
