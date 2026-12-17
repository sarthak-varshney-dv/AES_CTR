`ifndef AES_SCOREBOARD_SV
`define AES_SCOREBOARD_SV

// Minimal APB transaction scoreboard. It predicts CTR results when PT_PUSH is
// observed and checks ciphertext words as the AVIP monitor reports CT reads.
class aes_scoreboard extends uvm_subscriber #(apb_master_tx);
  `uvm_component_utils(aes_scoreboard)

  bit [31:0] key_regs[4];
  bit [31:0] iv_regs[4];
  bit [31:0] pt_regs[4];
  bit [127:0] loaded_key;
  bit [127:0] counter;
  bit key_valid;
  bit iv_valid;
  bit [127:0] expected_blocks[$];
  int unsigned checks;
  int unsigned errors;

  function new(string name = "aes_scoreboard", uvm_component parent = null);
    super.new(name, parent);
  endfunction

  virtual function void start_of_simulation_phase(uvm_phase phase);
    super.start_of_simulation_phase(phase);
    if (!aes_ref_pkg::aes_ref_model::self_test())
      `uvm_fatal("AES_REF", "AES reference model self-test failed")
    `uvm_info("AES_REF", "AES reference model NIST self-test passed", UVM_LOW)
  endfunction

  virtual function void write(apb_master_tx t);
    int unsigned idx;
    bit [127:0] expected;
    bit [31:0] expected_word;

    if (t.paddr >= 7'h10 && t.paddr <= 7'h1C) begin
      idx = (t.paddr - 7'h10) >> 2;
      if (t.pwrite == WRITE && t.pslverr == NO_ERROR)
        key_regs[idx] = merge_bytes(key_regs[idx], t.pwdata, t.pstrb);
      else if (t.pwrite == READ && t.prdata !== 32'd0)
        `uvm_error("AES_KEY_READBACK", $sformatf("KEY%0d must read as zero, got %08h", idx, t.prdata))
    end else if (t.paddr >= 7'h20 && t.paddr <= 7'h2C) begin
      idx = (t.paddr - 7'h20) >> 2;
      if (t.pwrite == WRITE && t.pslverr == NO_ERROR)
        iv_regs[idx] = merge_bytes(iv_regs[idx], t.pwdata, t.pstrb);
    end else if (t.paddr >= 7'h30 && t.paddr <= 7'h3C) begin
      idx = (t.paddr - 7'h30) >> 2;
      if (t.pwrite == WRITE && t.pslverr == NO_ERROR)
        pt_regs[idx] = merge_bytes(pt_regs[idx], t.pwdata, t.pstrb);
    end else if (t.paddr == 7'h00 && t.pwrite == WRITE && t.pslverr == NO_ERROR) begin
      if (t.pstrb[0] && t.pwdata[3]) begin
        foreach (key_regs[i]) begin
          key_regs[i] = '0;
          iv_regs[i] = '0;
          pt_regs[i] = '0;
        end
        loaded_key = '0;
        counter = '0;
        key_valid = 1'b0;
        iv_valid = 1'b0;
        expected_blocks.delete();
      end
      if (t.pstrb[0] && t.pwdata[0]) begin
        loaded_key = {key_regs[0], key_regs[1], key_regs[2], key_regs[3]};
        key_valid = 1'b1;
      end
      if (t.pstrb[0] && t.pwdata[1]) begin
        counter = {iv_regs[0], iv_regs[1], iv_regs[2], iv_regs[3]};
        iv_valid = 1'b1;
      end
      if (t.pstrb[0] && t.pwdata[2] && t.pslverr == NO_ERROR) begin
        if (!key_valid || !iv_valid) begin
          errors++;
          `uvm_error("AES_SB_STATE", "PT_PUSH observed before successful KEY_LOAD and IV_LOAD")
        end else begin
          expected_blocks.push_back(
            aes_ref_pkg::aes_ref_model::ctr_crypt(loaded_key, counter,
              {pt_regs[0], pt_regs[1], pt_regs[2], pt_regs[3]}));
          counter = aes_ref_pkg::aes_ref_model::ctr_inc(counter);
        end
      end
    end else if (t.paddr >= 7'h40 && t.paddr <= 7'h4C && t.pwrite == READ) begin
      idx = (t.paddr - 7'h40) >> 2;
      if (t.pslverr != NO_ERROR) begin
        errors++;
        `uvm_error("AES_CT_ERR", $sformatf("CT%0d read returned PSLVERR", idx))
      end else if (expected_blocks.size() != 0 && t.prdata != 0) begin
        expected = expected_blocks[0];
        expected_word = expected[127 - 32*idx -: 32];
        checks++;
        if (t.prdata !== expected_word) begin
          errors++;
          `uvm_error("AES_CT_MISMATCH", $sformatf("CT%0d got %08h expected %08h", idx, t.prdata, expected_word))
        end else begin
          `uvm_info("AES_CT_MATCH", $sformatf("CT%0d matched %08h", idx, t.prdata), UVM_LOW)
          if (idx == 3) void'(expected_blocks.pop_front());
        end
      end
    end
  endfunction

  function automatic bit [31:0] merge_bytes(bit [31:0] old_value,
                                             bit [31:0] new_value,
                                             bit [3:0] strobe);
    bit [31:0] merged = old_value;
    for (int lane = 0; lane < 4; lane++)
      if (strobe[lane]) merged[8*lane +: 8] = new_value[8*lane +: 8];
    return merged;
  endfunction

  virtual function void report_phase(uvm_phase phase);
    super.report_phase(phase);
    `uvm_info("AES_SB_SUMMARY", $sformatf("ciphertext word checks=%0d errors=%0d pending blocks=%0d",
              checks, errors, expected_blocks.size()), UVM_NONE)
    if (expected_blocks.size() != 0)
      `uvm_warning("AES_SB_PENDING", $sformatf("%0d predicted block(s) were not fully read", expected_blocks.size()))
  endfunction
endclass

`endif
