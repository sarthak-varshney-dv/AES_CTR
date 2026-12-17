// ============================================================================
// aes_ref_model.sv : INDEPENDENT golden model. Deliberately NOT a copy of RTL.
//
//  RTL (per spec)                         This model
//  ----------------------------------     ------------------------------------
//  iterative, 1 round / clock             whole block in one function call
//  S-box as lookup table (LUT)            S-box COMPUTED: GF(2^8) inverse via
//                                         x^254 square-multiply + affine map
//  key expansion in RAM, 1 key / clock    word-oriented expansion w[0..43]
//  MixColumns as GF multiply 2/3          MixColumns as xtime / "t-sum" form
//  128-bit counter adder                  two 64-bit halves + explicit carry
// ============================================================================
package aes_ref_pkg;
  typedef bit [127:0] u128;
  typedef bit [31:0]  u32;
  typedef bit [7:0]   u8;

  class aes_ref_model;
    static function u8 xtime(u8 a);
      return a[7] ? u8'((a << 1) ^ 8'h1b) : u8'(a << 1);
    endfunction

    static function u8 gmul(u8 a, u8 b);
      u8 p = 0;
      for (int i = 0; i < 8; i++) begin
        if (b[0]) 
        p ^= a;
        a = xtime(a);
        b = b >> 1;
      end
      return p;
    endfunction

    static function u8 ginv(u8 a);              // a^254 ; 0 -> 0
      u8 r = 8'h01, base = a;
      int e = 254;
      if (a == 0) 
      return 8'h00;
      while (e != 0) begin
        if (e & 1) 
        r = gmul(r, base);
        base = gmul(base, base);
        e = e >> 1;
      end
      return r;
    endfunction

    static function u8 rotl8(u8 x, int n);
      return u8'((x << n) | (x >> (8 - n)));
    endfunction

    static function u8 sbox(u8 x);
      u8 b = ginv(x);
      return b ^ rotl8(b,1) ^ rotl8(b,2) ^ rotl8(b,3) ^ rotl8(b,4) ^ 8'h63;
    endfunction

    static function void expand_key(u128 key, ref u32 w[44]);
      u8  rc = 8'h01;
      u32 t;
      for (int i = 0; i < 4; i++) 
      w[i] = key[127 - 32*i -: 32];
      for (int i = 4; i < 44; i++) begin
        t = w[i-1];
        if (i % 4 == 0) begin
          t = {t[23:0], t[31:24]};                                              // RotWord
          t = {sbox(t[31:24]), sbox(t[23:16]), sbox(t[15:8]), sbox(t[7:0])};    // SubWord
          t = t ^ {rc, 24'h0};
          rc = xtime(rc);
        end
        w[i] = w[i-4] ^ t;
      end
    endfunction

    static function void add_rk(ref u8 s[4][4], ref u32 w[44], input int rd);
      for (int c = 0; c < 4; c++)
        for (int r = 0; r < 4; r++) s[c][r] ^= w[4*rd + c][31 - 8*r -: 8];
    endfunction

    static function u128 encrypt_block(u128 key, u128 pt);
      u32 w[44];
      u8  s[4][4];     // s[col][row]
      u8  n[4][4];
      u8  a0, a1, a2, a3, t;
      u128 res;
      expand_key(key, w);
      for (int c = 0; c < 4; c++)
        for (int r = 0; r < 4; r++) 
          s[c][r] = pt[127 - 8*(4*c+r) -: 8];
          add_rk(s, w, 0);
      for (int rd = 1; rd <= 10; rd++) begin
        for (int c = 0; c < 4; c++) 
        for (int r = 0; r < 4; r++) 
        s[c][r] = sbox(s[c][r]);
        for (int c = 0; c < 4; c++) 
        for (int r = 0; r < 4; r++) 
        n[c][r] = s[(c+r)%4][r]; // ShiftRows
        s = n;
        if (rd != 10) begin                                                           // MixColumns
          for (int c = 0; c < 4; c++) begin
            a0 = s[c][0]; 
            a1 = s[c][1]; 
            a2 = s[c][2]; 
            a3 = s[c][3];
            t  = a0 ^ a1 ^ a2 ^ a3;
            s[c][0] = a0 ^ t ^ xtime(a0 ^ a1);
            s[c][1] = a1 ^ t ^ xtime(a1 ^ a2);
            s[c][2] = a2 ^ t ^ xtime(a2 ^ a3);
            s[c][3] = a3 ^ t ^ xtime(a3 ^ a0);
          end
        end
        add_rk(s, w, rd);
      end
      for (int c = 0; c < 4; c++) 
      for (int r = 0; r < 4; r++) 
      res[127 - 8*(4*c+r) -: 8] = s[c][r];
      return res;
    endfunction

    static function u128 ctr_inc(u128 c);                 // 64+64 with explicit carry
      bit [63:0] hi = c[127:64], lo = c[63:0];
      bit carry = (lo == 64'hFFFF_FFFF_FFFF_FFFF);
      lo = lo + 64'd1;
      if (carry) 
      hi = hi + 64'd1;
      return {hi, lo};
    endfunction

    static function u128 ctr_crypt(u128 key, u128 ctr, u128 din);   // encrypt == decrypt
      return din ^ encrypt_block(key, ctr);
    endfunction

    static function bit self_test();
      u128 K = 128'h2b7e151628aed2a6abf7158809cf4f3c;
      u128 C = 128'hf0f1f2f3f4f5f6f7f8f9fafbfcfdfeff;
      u128 P [4] = '{128'h6bc1bee22e409f96e93d7e117393172a, 128'hae2d8a571e03ac9c9eb76fac45af8e51,
                     128'h30c81c46a35ce411e5fbc1191a0a52ef, 128'hf69f2445df4f9b17ad2b417be66c3710};
      u128 E [4] = '{128'h874d6191b620e3261bef6864990db6ce, 128'h9806f66b7970fdff8617187bb9fffdff,
                     128'h5ae4df3edbd5d35e5b4f09020db03eab, 128'h1e031dda2fbe03d1792170a0f3009cee};
      if (encrypt_block(128'h000102030405060708090a0b0c0d0e0f,
                        128'h00112233445566778899aabbccddeeff) !== 128'h69c4e0d86a7b0430d8cdb78070b4c55a)
        return 0;
      for (int i = 0; i < 4; i++) begin
        if (ctr_crypt(K, C, P[i]) !== E[i]) return 0;
        C = ctr_inc(C);
      end
      if (ctr_inc({128{1'b1}}) !== 128'h0) 
        return 0;
      if (ctr_inc(128'h0000_0000_0000_0000_FFFF_FFFF_FFFF_FFFF) !== 128'h0000_0000_0000_0001_0000_0000_0000_0000) 
        return 0;
      return 1;
    endfunction
  endclass
endpackage
