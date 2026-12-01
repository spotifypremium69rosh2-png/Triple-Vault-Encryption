/**
 * Self-contained pure-JS cryptographic runtime (SHA-256, HMAC-SHA256, PBKDF2-HMAC-SHA256,
 * AES-256-GCM, 256-entry Emoji decoder, and Triple Base64 decoder) for standalone Protected HTML
 * launchers running in any browser context including Android content:// and file://.
 */

export const BROWSER_CRYPTO_RUNTIME_JS = String.raw`
(function (root) {
  var te = typeof TextEncoder !== 'undefined' ? new TextEncoder() : null;
  var td = typeof TextDecoder !== 'undefined' ? new TextDecoder('utf-8', { fatal: true }) : null;

  function utf8Encode(str) {
    if (te) return te.encode(str);
    var out = [];
    for (var i = 0; i < str.length; i++) {
      var c = str.charCodeAt(i);
      if (c < 0x80) out.push(c);
      else if (c < 0x800) out.push(0xc0 | (c >> 6), 0x80 | (c & 0x3f));
      else if (c >= 0xd800 && c <= 0xdbff && i + 1 < str.length) {
        var c2 = str.charCodeAt(++i);
        var cp = 0x10000 + (((c & 0x3ff) << 10) | (c2 & 0x3ff));
        out.push(0xf0 | (cp >> 18), 0x80 | ((cp >> 12) & 0x3f), 0x80 | ((cp >> 6) & 0x3f), 0x80 | (cp & 0x3f));
      } else {
        out.push(0xe0 | (c >> 12), 0x80 | ((c >> 6) & 0x3f), 0x80 | (c & 0x3f));
      }
    }
    return new Uint8Array(out);
  }

  function utf8Decode(bytes) {
    if (td) return td.decode(bytes);
    var out = '';
    for (var i = 0; i < bytes.length; ) {
      var b0 = bytes[i++];
      if (b0 < 0x80) out += String.fromCharCode(b0);
      else if ((b0 & 0xe0) === 0xc0) out += String.fromCharCode(((b0 & 0x1f) << 6) | (bytes[i++] & 0x3f));
      else if ((b0 & 0xf0) === 0xe0) out += String.fromCharCode(((b0 & 0x0f) << 12) | ((bytes[i++] & 0x3f) << 6) | (bytes[i++] & 0x3f));
      else {
        var cp = ((b0 & 0x07) << 18) | ((bytes[i++] & 0x3f) << 12) | ((bytes[i++] & 0x3f) << 6) | (bytes[i++] & 0x3f);
        cp -= 0x10000;
        out += String.fromCharCode(0xd800 | (cp >> 10), 0xdc00 | (cp & 0x3ff));
      }
    }
    return out;
  }

  function base64ToBytes(b64) {
    var bin = atob(String(b64 || '').trim());
    var out = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  function hexToBytes(hex) {
    var clean = String(hex || '').trim();
    var out = new Uint8Array(clean.length >> 1);
    for (var i = 0; i < out.length; i++) {
      out[i] = parseInt(clean.substr(i * 2, 2), 16);
    }
    return out;
  }

  function bytesToHex(bytes) {
    var out = '';
    for (var i = 0; i < bytes.length; i++) {
      var h = bytes[i].toString(16);
      out += h.length === 1 ? '0' + h : h;
    }
    return out;
  }

  var SHA_K = new Uint32Array([
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
  ]);

  function rotr(x, n) {
    return (x >>> n) | (x << (32 - n));
  }

  function sha256Bytes(msg) {
    var len = msg.length;
    var bitLenHi = Math.floor((len * 8) / 0x100000000);
    var bitLenLo = (len * 8) >>> 0;
    var paddedLen = ((len + 9 + 63) >> 6) << 6;
    var padded = new Uint8Array(paddedLen);
    padded.set(msg);
    padded[len] = 0x80;
    padded[paddedLen - 8] = (bitLenHi >>> 24) & 0xff;
    padded[paddedLen - 7] = (bitLenHi >>> 16) & 0xff;
    padded[paddedLen - 6] = (bitLenHi >>> 8) & 0xff;
    padded[paddedLen - 5] = bitLenHi & 0xff;
    padded[paddedLen - 4] = (bitLenLo >>> 24) & 0xff;
    padded[paddedLen - 3] = (bitLenLo >>> 16) & 0xff;
    padded[paddedLen - 2] = (bitLenLo >>> 8) & 0xff;
    padded[paddedLen - 1] = bitLenLo & 0xff;

    var h0 = 0x6a09e667, h1 = 0xbb67ae85, h2 = 0x3c6ef372, h3 = 0xa54ff53a;
    var h4 = 0x510e527f, h5 = 0x9b05688c, h6 = 0x1f83d9ab, h7 = 0x5be0cd19;
    var w = new Uint32Array(64);

    for (var offset = 0; offset < paddedLen; offset += 64) {
      for (var i = 0; i < 16; i++) {
        var j = offset + i * 4;
        w[i] = ((padded[j] << 24) | (padded[j + 1] << 16) | (padded[j + 2] << 8) | padded[j + 3]) >>> 0;
      }
      for (var i = 16; i < 64; i++) {
        var s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >>> 3);
        var s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >>> 10);
        w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
      }
      var a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
      for (var i = 0; i < 64; i++) {
        var S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
        var ch = (e & f) ^ (~e & g);
        var temp1 = (h + S1 + ch + SHA_K[i] + w[i]) >>> 0;
        var S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
        var maj = (a & b) ^ (a & c) ^ (b & c);
        var temp2 = (S0 + maj) >>> 0;
        h = g; g = f; f = e; e = (d + temp1) >>> 0;
        d = c; c = b; b = a; a = (temp1 + temp2) >>> 0;
      }
      h0 = (h0 + a) >>> 0; h1 = (h1 + b) >>> 0; h2 = (h2 + c) >>> 0; h3 = (h3 + d) >>> 0;
      h4 = (h4 + e) >>> 0; h5 = (h5 + f) >>> 0; h6 = (h6 + g) >>> 0; h7 = (h7 + h) >>> 0;
    }

    var out = new Uint8Array(32);
    var hs = [h0, h1, h2, h3, h4, h5, h6, h7];
    for (var i = 0; i < 8; i++) {
      out[i * 4] = (hs[i] >>> 24) & 0xff;
      out[i * 4 + 1] = (hs[i] >>> 16) & 0xff;
      out[i * 4 + 2] = (hs[i] >>> 8) & 0xff;
      out[i * 4 + 3] = hs[i] & 0xff;
    }
    return out;
  }

  function hmacSha256(key, msg) {
    var k = key.length > 64 ? sha256Bytes(key) : key;
    var ipad = new Uint8Array(64 + msg.length);
    var opad = new Uint8Array(64 + 32);
    for (var i = 0; i < 64; i++) {
      var kb = i < k.length ? k[i] : 0;
      ipad[i] = kb ^ 0x36;
      opad[i] = kb ^ 0x5c;
    }
    ipad.set(msg, 64);
    opad.set(sha256Bytes(ipad), 64);
    return sha256Bytes(opad);
  }

  function pbkdf2Sha256(passwordBytes, saltBytes, iterations, dkLen) {
    var blocks = Math.ceil(dkLen / 32);
    var out = new Uint8Array(blocks * 32);
    var saltBlock = new Uint8Array(saltBytes.length + 4);
    saltBlock.set(saltBytes);
    for (var b = 1; b <= blocks; b++) {
      saltBlock[saltBytes.length] = (b >>> 24) & 0xff;
      saltBlock[saltBytes.length + 1] = (b >>> 16) & 0xff;
      saltBlock[saltBytes.length + 2] = (b >>> 8) & 0xff;
      saltBlock[saltBytes.length + 3] = b & 0xff;
      var u = hmacSha256(passwordBytes, saltBlock);
      var t = new Uint8Array(u);
      for (var iter = 1; iter < iterations; iter++) {
        u = hmacSha256(passwordBytes, u);
        for (var j = 0; j < 32; j++) t[j] ^= u[j];
      }
      out.set(t, (b - 1) * 32);
    }
    return out.subarray(0, dkLen);
  }

  var AES_SBOX = new Uint8Array([
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16
  ]);
  var AES_RCON = [0x01,0x02,0x04,0x08,0x10,0x20,0x40,0x80,0x1b,0x36];

  function aes256ExpandKey(key32) {
    var rk = new Uint32Array(60);
    for (var i = 0; i < 8; i++) {
      rk[i] = ((key32[i * 4] << 24) | (key32[i * 4 + 1] << 16) | (key32[i * 4 + 2] << 8) | key32[i * 4 + 3]) >>> 0;
    }
    for (var i = 8; i < 60; i++) {
      var temp = rk[i - 1];
      if (i % 8 === 0) {
        temp = ((AES_SBOX[(temp >>> 16) & 0xff] << 24) |
                (AES_SBOX[(temp >>> 8) & 0xff] << 16) |
                (AES_SBOX[temp & 0xff] << 8) |
                AES_SBOX[(temp >>> 24) & 0xff]) >>> 0;
        temp ^= (AES_RCON[(i / 8) - 1] << 24) >>> 0;
      } else if (i % 8 === 4) {
        temp = ((AES_SBOX[(temp >>> 24) & 0xff] << 24) |
                (AES_SBOX[(temp >>> 16) & 0xff] << 16) |
                (AES_SBOX[(temp >>> 8) & 0xff] << 8) |
                AES_SBOX[temp & 0xff]) >>> 0;
      }
      rk[i] = (rk[i - 8] ^ temp) >>> 0;
    }
    return rk;
  }

  function xtime(a) {
    return ((a << 1) ^ ((a & 0x80) ? 0x1b : 0)) & 0xff;
  }

  function aes256EncryptBlock(rk, inp, out) {
    var s = new Uint8Array(16);
    for (var c = 0; c < 4; c++) {
      var k = rk[c];
      s[c * 4] = inp[c * 4] ^ ((k >>> 24) & 0xff);
      s[c * 4 + 1] = inp[c * 4 + 1] ^ ((k >>> 16) & 0xff);
      s[c * 4 + 2] = inp[c * 4 + 2] ^ ((k >>> 8) & 0xff);
      s[c * 4 + 3] = inp[c * 4 + 3] ^ (k & 0xff);
    }

    for (var round = 1; round <= 14; round++) {
      // SubBytes + ShiftRows
      var t0 = AES_SBOX[s[0]],  t4 = AES_SBOX[s[4]],  t8 = AES_SBOX[s[8]],  t12 = AES_SBOX[s[12]];
      var t1 = AES_SBOX[s[5]],  t5 = AES_SBOX[s[9]],  t9 = AES_SBOX[s[13]], t13 = AES_SBOX[s[1]];
      var t2 = AES_SBOX[s[10]], t6 = AES_SBOX[s[14]], t10 = AES_SBOX[s[2]], t14 = AES_SBOX[s[6]];
      var t3 = AES_SBOX[s[15]], t7 = AES_SBOX[s[3]],  t11 = AES_SBOX[s[7]], t15 = AES_SBOX[s[11]];

      if (round < 14) {
        var cols = [[t0, t1, t2, t3], [t4, t5, t6, t7], [t8, t9, t10, t11], [t12, t13, t14, t15]];
        for (var c = 0; c < 4; c++) {
          var a0 = cols[c][0], a1 = cols[c][1], a2 = cols[c][2], a3 = cols[c][3];
          var tmp = a0 ^ a1 ^ a2 ^ a3;
          var rkVal = rk[round * 4 + c];
          s[c * 4]     = a0 ^ tmp ^ xtime(a0 ^ a1) ^ ((rkVal >>> 24) & 0xff);
          s[c * 4 + 1] = a1 ^ tmp ^ xtime(a1 ^ a2) ^ ((rkVal >>> 16) & 0xff);
          s[c * 4 + 2] = a2 ^ tmp ^ xtime(a2 ^ a3) ^ ((rkVal >>> 8) & 0xff);
          s[c * 4 + 3] = a3 ^ tmp ^ xtime(a3 ^ a0) ^ (rkVal & 0xff);
        }
      } else {
        var f = [t0,t1,t2,t3,t4,t5,t6,t7,t8,t9,t10,t11,t12,t13,t14,t15];
        for (var c = 0; c < 4; c++) {
          var rkVal = rk[56 + c];
          out[c * 4]     = f[c * 4] ^ ((rkVal >>> 24) & 0xff);
          out[c * 4 + 1] = f[c * 4 + 1] ^ ((rkVal >>> 16) & 0xff);
          out[c * 4 + 2] = f[c * 4 + 2] ^ ((rkVal >>> 8) & 0xff);
          out[c * 4 + 3] = f[c * 4 + 3] ^ (rkVal & 0xff);
        }
      }
    }
  }

  function gfMul(x, h) {
    var z0 = 0, z1 = 0, z2 = 0, z3 = 0;
    var v0 = h[0], v1 = h[1], v2 = h[2], v3 = h[3];
    for (var w = 0; w < 4; w++) {
      var xw = x[w];
      for (var b = 31; b >= 0; b--) {
        if ((xw >>> b) & 1) {
          z0 = (z0 ^ v0) >>> 0;
          z1 = (z1 ^ v1) >>> 0;
          z2 = (z2 ^ v2) >>> 0;
          z3 = (z3 ^ v3) >>> 0;
        }
        var lsb = v3 & 1;
        v3 = (v3 >>> 1) | ((v2 & 1) << 31);
        v2 = (v2 >>> 1) | ((v1 & 1) << 31);
        v1 = (v1 >>> 1) | ((v0 & 1) << 31);
        v0 = v0 >>> 1;
        if (lsb) v0 = (v0 ^ 0xe1000000) >>> 0;
      }
    }
    return [z0 >>> 0, z1 >>> 0, z2 >>> 0, z3 >>> 0];
  }

  function ghashFeed(y, h, data) {
    for (var offset = 0; offset < data.length; offset += 16) {
      var blk = new Uint8Array(16);
      var end = Math.min(offset + 16, data.length);
      blk.set(data.subarray(offset, end));
      for (var w = 0; w < 4; w++) {
        var j = w * 4;
        var word = ((blk[j] << 24) | (blk[j + 1] << 16) | (blk[j + 2] << 8) | blk[j + 3]) >>> 0;
        y[w] = (y[w] ^ word) >>> 0;
      }
      var next = gfMul(y, h);
      y[0] = next[0]; y[1] = next[1]; y[2] = next[2]; y[3] = next[3];
    }
  }

  function aes256GcmDecryptSync(key32, iv12, aad, ciphertext, authTag16) {
    if (key32.length !== 32 || iv12.length !== 12 || authTag16.length !== 16) {
      throw new Error('INVALID_GCM_PARAMS');
    }
    var rk = aes256ExpandKey(key32);
    var zero = new Uint8Array(16);
    var hBytes = new Uint8Array(16);
    aes256EncryptBlock(rk, zero, hBytes);
    var h = [
      ((hBytes[0] << 24) | (hBytes[1] << 16) | (hBytes[2] << 8) | hBytes[3]) >>> 0,
      ((hBytes[4] << 24) | (hBytes[5] << 16) | (hBytes[6] << 8) | hBytes[7]) >>> 0,
      ((hBytes[8] << 24) | (hBytes[9] << 16) | (hBytes[10] << 8) | hBytes[11]) >>> 0,
      ((hBytes[12] << 24) | (hBytes[13] << 16) | (hBytes[14] << 8) | hBytes[15]) >>> 0
    ];

    var j0 = new Uint8Array(16);
    j0.set(iv12);
    j0[15] = 1;

    var s0 = new Uint8Array(16);
    aes256EncryptBlock(rk, j0, s0);

    // GHASH(H, AAD, Ciphertext)
    var y = [0, 0, 0, 0];
    if (aad && aad.length > 0) ghashFeed(y, h, aad);
    if (ciphertext && ciphertext.length > 0) ghashFeed(y, h, ciphertext);
    var aadBits = (aad ? aad.length : 0) * 8;
    var ctBits = ciphertext.length * 8;
    var lenBlk = new Uint8Array(16);
    var aadHi = Math.floor(aadBits / 0x100000000);
    var aadLo = aadBits >>> 0;
    var ctHi = Math.floor(ctBits / 0x100000000);
    var ctLo = ctBits >>> 0;
    lenBlk[0] = (aadHi >>> 24) & 0xff; lenBlk[1] = (aadHi >>> 16) & 0xff; lenBlk[2] = (aadHi >>> 8) & 0xff; lenBlk[3] = aadHi & 0xff;
    lenBlk[4] = (aadLo >>> 24) & 0xff; lenBlk[5] = (aadLo >>> 16) & 0xff; lenBlk[6] = (aadLo >>> 8) & 0xff; lenBlk[7] = aadLo & 0xff;
    lenBlk[8] = (ctHi >>> 24) & 0xff;   lenBlk[9] = (ctHi >>> 16) & 0xff;  lenBlk[10] = (ctHi >>> 8) & 0xff; lenBlk[11] = ctHi & 0xff;
    lenBlk[12] = (ctLo >>> 24) & 0xff;  lenBlk[13] = (ctLo >>> 16) & 0xff; lenBlk[14] = (ctLo >>> 8) & 0xff; lenBlk[15] = ctLo & 0xff;
    ghashFeed(y, h, lenBlk);

    var tagDiff = 0;
    for (var w = 0; w < 4; w++) {
      var yWord = y[w];
      for (var b = 0; b < 4; b++) {
        var idx = w * 4 + b;
        var gByte = (yWord >>> ((3 - b) * 8)) & 0xff;
        var expectedByte = s0[idx] ^ gByte;
        tagDiff |= expectedByte ^ authTag16[idx];
      }
    }
    if (tagDiff !== 0) {
      throw new Error('GCM_AUTH_FAILED');
    }

    // GCTR Decrypt
    var plaintext = new Uint8Array(ciphertext.length);
    var cb = new Uint8Array(j0);
    var ks = new Uint8Array(16);
    var ctr = 1;
    for (var offset = 0; offset < ciphertext.length; offset += 16) {
      ctr = (ctr + 1) >>> 0;
      cb[12] = (ctr >>> 24) & 0xff;
      cb[13] = (ctr >>> 16) & 0xff;
      cb[14] = (ctr >>> 8) & 0xff;
      cb[15] = ctr & 0xff;
      aes256EncryptBlock(rk, cb, ks);
      var chunkLen = Math.min(16, ciphertext.length - offset);
      for (var i = 0; i < chunkLen; i++) {
        plaintext[offset + i] = ciphertext[offset + i] ^ ks[i];
      }
    }
    return plaintext;
  }

  async function sha256HexAsync(str) {
    var bytes = utf8Encode(str);
    if (root.crypto && root.crypto.subtle) {
      var digest = await root.crypto.subtle.digest('SHA-256', bytes);
      return bytesToHex(new Uint8Array(digest));
    }
    return bytesToHex(sha256Bytes(bytes));
  }

  async function aes256GcmDecryptAsync(key32, iv12, aad, ciphertext, authTag16) {
    if (root.crypto && root.crypto.subtle) {
      var combined = new Uint8Array(ciphertext.length + 16);
      combined.set(ciphertext);
      combined.set(authTag16, ciphertext.length);
      var cryptoKey = await root.crypto.subtle.importKey('raw', key32, { name: 'AES-GCM' }, false, ['decrypt']);
      var plainBuf = await root.crypto.subtle.decrypt(
        { name: 'AES-GCM', iv: iv12, additionalData: aad, tagLength: 128 },
        cryptoKey,
        combined
      );
      return new Uint8Array(plainBuf);
    }
    return aes256GcmDecryptSync(key32, iv12, aad, ciphertext, authTag16);
  }

  async function pbkdf2Sha256Async(passwordStr, saltHex, iterations) {
    var pwBytes = utf8Encode(passwordStr);
    var saltBytes = hexToBytes(saltHex);
    if (root.crypto && root.crypto.subtle) {
      var baseKey = await root.crypto.subtle.importKey('raw', pwBytes, 'PBKDF2', false, ['deriveBits']);
      var bits = await root.crypto.subtle.deriveBits(
        { name: 'PBKDF2', salt: saltBytes, iterations: iterations, hash: 'SHA-256' },
        baseKey,
        256
      );
      return new Uint8Array(bits);
    }
    return pbkdf2Sha256(pwBytes, saltBytes, iterations, 32);
  }

  var EMOJI_MAP = (function () {
    var ranges = [
      [0x1f300, 0x1f320],
      [0x1f330, 0x1f37c],
      [0x1f380, 0x1f393],
      [0x1f3a0, 0x1f3c4],
      [0x1f3e0, 0x1f3f0],
      [0x1f400, 0x1f43e],
      [0x1f440, 0x1f440],
      [0x1f442, 0x1f450]
    ];
    var map = new Map();
    var idx = 0;
    for (var r = 0; r < ranges.length; r++) {
      for (var cp = ranges[r][0]; cp <= ranges[r][1]; cp++) {
        map.set(String.fromCodePoint(cp), idx++);
        if (idx === 256) return map;
      }
    }
    return map;
  })();

  function reverseTripleBase64ToEmoji(layer5Payload) {
    var l4 = utf8Decode(base64ToBytes(layer5Payload));
    var l3 = utf8Decode(base64ToBytes(l4));
    var l2Bytes = base64ToBytes(l3);
    return utf8Decode(l2Bytes);
  }

  function decodeEmojiToBytes(emojiStr) {
    var syms = Array.from(emojiStr);
    var out = new Uint8Array(syms.length);
    for (var i = 0; i < syms.length; i++) {
      var val = EMOJI_MAP.get(syms[i]);
      if (val === undefined) throw new Error('INVALID_EMOJI_TOKEN');
      out[i] = val;
    }
    return out;
  }

  async function decryptLayer5WithDek(layer5Payload, dek32, aadMeta) {
    var layer2Emoji = reverseTripleBase64ToEmoji(layer5Payload);
    var layer1Binary = decodeEmojiToBytes(layer2Emoji);
    if (layer1Binary.length < 32 ||
        layer1Binary[0] !== 0x54 || layer1Binary[1] !== 0x56 ||
        layer1Binary[2] !== 0x31 || layer1Binary[3] !== 0x21) {
      throw new Error('INVALID_ENVELOPE_HEADER');
    }
    var nonce = layer1Binary.subarray(4, 16);
    var authTag = layer1Binary.subarray(16, 32);
    var ciphertext = layer1Binary.subarray(32);
    var aadCanonical = JSON.stringify({
      appId: aadMeta.appId,
      originalFilename: aadMeta.originalFilename,
      encryptionTimestamp: aadMeta.encryptionTimestamp,
      version: aadMeta.version
    });
    var plainBytes = await aes256GcmDecryptAsync(dek32, nonce, utf8Encode(aadCanonical), ciphertext, authTag);
    return JSON.parse(utf8Decode(plainBytes));
  }

  async function unlockOfflineEnvelopes(accessKey, envelopes, appId, layer5Payload, aadMeta) {
    if (!Array.isArray(envelopes) || envelopes.length === 0) {
      return { matched: false, noEnvelopes: true };
    }
    for (var i = 0; i < envelopes.length; i++) {
      var env = envelopes[i];
      if (!env || !env.saltHex || !env.ivBase64 || !env.authTagBase64 || !env.ciphertextBase64) continue;
      try {
        var wrappingKey = await pbkdf2Sha256Async(accessKey, env.saltHex, env.iterations || 5000);
        var iv = base64ToBytes(env.ivBase64);
        var tag = base64ToBytes(env.authTagBase64);
        var ct = base64ToBytes(env.ciphertextBase64);
        var aad = utf8Encode('TV-KEY-ENV:' + appId + ':' + env.keyId);
        var plainGrantBytes = await aes256GcmDecryptAsync(wrappingKey, iv, aad, ct, tag);
        var grant = JSON.parse(utf8Decode(plainGrantBytes));
        if (!grant || grant.app !== appId || !grant.k) continue;
        if (env.sync) grant.sync = true;
        var dekBytes = base64ToBytes(grant.k);
        var bundle = await decryptLayer5WithDek(layer5Payload, dekBytes, aadMeta);
        return { matched: true, grant: grant, bundle: bundle };
      } catch (e) {
        // Key did not decrypt this envelope; try next
      }
    }
    return { matched: false, noEnvelopes: false };
  }

  root.__TVCrypto = {
    sha256HexAsync: sha256HexAsync,
    sha256Bytes: sha256Bytes,
    pbkdf2Sha256: pbkdf2Sha256,
    aes256GcmDecryptSync: aes256GcmDecryptSync,
    decryptLayer5WithDek: decryptLayer5WithDek,
    unlockOfflineEnvelopes: unlockOfflineEnvelopes,
    base64ToBytes: base64ToBytes,
    utf8Encode: utf8Encode
  };
})(typeof window !== 'undefined' ? window : globalThis);
`;
