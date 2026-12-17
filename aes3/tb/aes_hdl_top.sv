`timescale 1ns/1ps

// AES integration HDL top. The APB AVIP master drives this interface;
// the AES accelerator is the only device driving the APB response pins.
module aes_hdl_top;
  import apb_global_pkg::*;

  bit pclk;
  bit preset_n;
  bit crypto_clk;
  bit crypto_rst_n;

  initial begin
    pclk = 1'b0;
    forever #5 pclk = ~pclk;       // 100 MHz
  end

  initial begin
    crypto_clk = 1'b0;
    forever #2.5 crypto_clk = ~crypto_clk; // 200 MHz
  end

  // Keep resets independent, while releasing the crypto domain before
  // the APB master starts issuing transactions.
  initial begin
    preset_n = 1'b1;
    crypto_rst_n = 1'b1;
    #1;
    preset_n = 1'b0;
    crypto_rst_n = 1'b0;
    repeat (5) @(posedge crypto_clk);
    crypto_rst_n = 1'b1;
    repeat (2) @(posedge pclk);
    preset_n = 1'b1;
  end

  apb_if apb_bus(pclk, preset_n);

  // Reuse the existing APB AVIP synthesizable master BFM.
  apb_master_agent_bfm apb_master_agent_bfm_h(apb_bus);

  aes_crypto_accel_top #(
    .PADDR_WIDTH(7)
  ) dut (
    .pclk         (pclk),
    .presetn      (preset_n),
    .paddr        (apb_bus.paddr[6:0]),
    .psel         (apb_bus.pselx[0]),
    .penable      (apb_bus.penable),
    .pwrite       (apb_bus.pwrite),
    .pwdata       (apb_bus.pwdata),
    .pstrb        (apb_bus.pstrb),
    .pprot        (apb_bus.pprot),
    .pready       (apb_bus.pready),
    .prdata       (apb_bus.prdata),
    .pslverr      (apb_bus.pslverr),
    .crypto_clk   (crypto_clk),
    .crypto_rst_n (crypto_rst_n)
  );

  initial begin
    $dumpfile("aes_apb.vcd");
    $dumpvars(0, aes_hdl_top);
  end
endmodule
