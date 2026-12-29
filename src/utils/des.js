/**
 * DES (Data Encryption Standard) — Implementasi Edukatif (Pure JavaScript)
 *
 * - Blok: 64-bit (8 byte)
 * - Struktur: 16 putaran Jaringan Feistel
 * - Mode: ECB / CBC (IV 8 byte)
 * - Padding: PKCS#7 (8 byte)
 * - Tanpa library kriptografi eksternal.
 *
 * Catatan: DES disertakan untuk pembelajaran/perbandingan, bukan untuk keamanan modern.
 */

import {
  BLOCK_SIZE,
  bytesToHex,
  hexToBytes,
  padPKCS7,
  unpadPKCS7,
  generateIV,
} from './blockCipher';

export const DES_BLOCK_SIZE = 8;
export const DES_ROUNDS = 16;

// Tabel pergeseran kiri (left circular shift) untuk C dan D pada tiap putaran (1..16)
const LEFT_SHIFTS = [1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1];

// Initial Permutation (IP) - 64 bit
const IP = [
  58, 50, 42, 34, 26, 18, 10, 2,
  60, 52, 44, 36, 28, 20, 12, 4,
  62, 54, 46, 38, 30, 22, 14, 6,
  64, 56, 48, 40, 32, 24, 16, 8,
  57, 49, 41, 33, 25, 17, 9, 1,
  59, 51, 43, 35, 27, 19, 11, 3,
  61, 53, 45, 37, 29, 21, 13, 5,
  63, 55, 47, 39, 31, 23, 15, 7,
];

// Inverse Initial Permutation (IP^-1)
const IP_INV = [
  40, 8, 48, 16, 56, 24, 64, 32,
  39, 7, 47, 15, 55, 23, 63, 31,
  38, 6, 46, 14, 54, 22, 62, 30,
  37, 5, 45, 13, 53, 21, 61, 29,
  36, 4, 44, 12, 52, 20, 60, 28,
  35, 3, 43, 11, 51, 19, 59, 27,
  34, 2, 42, 10, 50, 18, 58, 26,
  33, 1, 41, 9, 49, 17, 57, 25,
];

// Permuted Choice 1 (PC-1): 64-bit -> 56-bit (membuang bit paritas 8,16,24,32,40,48,56,64)
const PC1 = [
  57, 49, 41, 33, 25, 17, 9,
  1, 58, 50, 42, 34, 26, 18,
  10, 2, 59, 51, 43, 35, 27,
  19, 11, 3, 60, 52, 44, 36,
  63, 55, 47, 39, 31, 23, 15,
  7, 62, 54, 46, 38, 30, 22,
  14, 6, 61, 53, 45, 37, 29,
  21, 13, 5, 28, 20, 12, 4,
];

// Permuted Choice 2 (PC-2): 56-bit -> 48-bit
const PC2 = [
  14, 17, 11, 24, 1, 5,
  3, 28, 15, 6, 21, 10,
  23, 19, 12, 4, 26, 8,
  16, 7, 27, 20, 13, 2,
  41, 52, 31, 37, 47, 55,
  30, 40, 51, 45, 33, 48,
  44, 49, 39, 56, 34, 53,
  46, 42, 50, 36, 29, 32,
];

// Expansion (E): 32-bit -> 48-bit
const E_TABLE = [
  32, 1, 2, 3, 4, 5,
  4, 5, 6, 7, 8, 9,
  8, 9, 10, 11, 12, 13,
  12, 13, 14, 15, 16, 17,
  16, 17, 18, 19, 20, 21,
  20, 21, 22, 23, 24, 25,
  24, 25, 26, 27, 28, 29,
  28, 29, 30, 31, 32, 1,
];

// Permutation P (32-bit)
const P_TABLE = [
  16, 7, 20, 21,
  29, 12, 28, 17,
  1, 15, 23, 26,
  5, 18, 31, 10,
  2, 8, 24, 14,
  32, 27, 3, 9,
  19, 13, 30, 6,
  22, 11, 4, 25,
];

// 8 S-Boxes standar DES (masing-masing 4 baris x 16 kolom, output 4-bit)
const SBOXES = [
  // S1
  [
    [14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7],
    [0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12, 11, 9, 5, 3, 8],
    [4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0],
    [15, 12, 8, 2, 4, 9, 1, 7, 5, 11, 3, 14, 10, 0, 6, 13],
  ],
  // S2
  [
    [15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10],
    [3, 13, 4, 7, 15, 2, 8, 14, 12, 0, 1, 10, 6, 9, 11, 5],
    [0, 14, 7, 11, 10, 4, 13, 1, 5, 8, 12, 6, 9, 3, 2, 15],
    [13, 8, 10, 1, 3, 15, 4, 2, 11, 6, 7, 12, 0, 5, 14, 9],
  ],
  // S3
  [
    [10, 0, 9, 14, 6, 3, 15, 5, 1, 13, 12, 7, 11, 4, 2, 8],
    [13, 7, 0, 9, 3, 4, 6, 10, 2, 8, 5, 14, 12, 11, 15, 1],
    [13, 6, 4, 9, 8, 15, 3, 0, 11, 1, 2, 12, 5, 10, 14, 7],
    [1, 10, 13, 0, 6, 9, 8, 7, 4, 15, 14, 3, 11, 5, 2, 12],
  ],
  // S4
  [
    [7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15],
    [13, 8, 11, 5, 6, 15, 0, 3, 4, 7, 2, 12, 1, 10, 14, 9],
    [10, 6, 9, 0, 12, 11, 7, 13, 15, 1, 3, 14, 5, 2, 8, 4],
    [3, 15, 0, 6, 10, 1, 13, 8, 9, 4, 5, 11, 12, 7, 2, 14],
  ],
  // S5
  [
    [2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9],
    [14, 11, 2, 12, 4, 7, 13, 1, 5, 0, 15, 10, 3, 9, 8, 6],
    [4, 2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14],
    [11, 8, 12, 7, 1, 14, 2, 13, 6, 15, 0, 9, 10, 4, 5, 3],
  ],
  // S6
  [
    [12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11],
    [10, 15, 4, 2, 7, 12, 9, 5, 6, 1, 13, 14, 0, 11, 3, 8],
    [9, 14, 15, 5, 2, 8, 12, 3, 7, 0, 4, 10, 1, 13, 11, 6],
    [4, 3, 2, 12, 9, 5, 15, 10, 11, 14, 1, 7, 6, 0, 8, 13],
  ],
  // S7
  [
    [4, 11, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1],
    [13, 0, 11, 7, 4, 9, 1, 10, 14, 3, 5, 12, 2, 15, 8, 6],
    [1, 4, 11, 13, 12, 3, 7, 14, 10, 15, 6, 8, 0, 5, 9, 2],
    [6, 11, 13, 8, 1, 4, 10, 7, 9, 5, 0, 15, 14, 2, 3, 12],
  ],
  // S8
  [
    [13, 2, 8, 4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7],
    [1, 15, 13, 8, 10, 3, 7, 4, 12, 5, 6, 11, 0, 14, 9, 2],
    [7, 11, 4, 1, 9, 12, 14, 2, 0, 6, 10, 13, 15, 3, 5, 8],
    [2, 1, 14, 7, 4, 10, 8, 13, 15, 12, 9, 0, 3, 5, 6, 11],
  ],
];

const textEncoder = new TextEncoder();
const textDecoderStrict = new TextDecoder('utf-8', { fatal: true });
const textDecoderLossy = new TextDecoder('utf-8', { fatal: false });

function getBit(bytes, bitIndex1Based) {
  // bitIndex1Based: 1 = MSB bit pertama (bit 7 dari byte 0)
  const idx = bitIndex1Based - 1;
  const byteIndex = Math.floor(idx / 8);
  const bitInByte = 7 - (idx % 8);
  return (bytes[byteIndex] >> bitInByte) & 1;
}

function setBit(bytes, bitIndex1Based, value) {
  const idx = bitIndex1Based - 1;
  const byteIndex = Math.floor(idx / 8);
  const bitInByte = 7 - (idx % 8);
  if (value) {
    bytes[byteIndex] |= (1 << bitInByte);
  } else {
    bytes[byteIndex] &= ~(1 << bitInByte);
  }
}

function permuteBits(inputBytes, table) {
  const outLen = Math.ceil(table.length / 8);
  const out = new Uint8Array(outLen);
  for (let i = 0; i < table.length; i++) {
    const bit = getBit(inputBytes, table[i]);
    setBit(out, i + 1, bit);
  }
  return out;
}

function leftShift28(value28, shifts) {
  const s = shifts % 28;
  return ((value28 << s) | (value28 >>> (28 - s))) & 0x0fffffff;
}

function bytesTo28Bits(bytes, offsetBit1Based) {
  // baca 28 bit mulai offset (1-based dalam buffer 56-bit yang disimpan sebagai 7 byte)
  let val = 0;
  for (let i = 0; i < 28; i++) {
    val = (val << 1) | getBit(bytes, offsetBit1Based + i);
  }
  return val >>> 0;
}

function bits28To56Bytes(c28, d28) {
  // simpan C dan D (masing-masing 28 bit) ke buffer 7 byte (56 bit)
  const out = new Uint8Array(7);
  for (let i = 0; i < 28; i++) {
    const bit = (c28 >>> (27 - i)) & 1;
    setBit(out, i + 1, bit);
  }
  for (let i = 0; i < 28; i++) {
    const bit = (d28 >>> (27 - i)) & 1;
    setBit(out, 28 + i + 1, bit);
  }
  return out;
}

/**
 * Konversi Secret Key teks bebas menjadi kunci DES 64-bit (8 byte).
 * Pendekatan edukatif (tanpa library eksternal):
 * - encode UTF-8
 * - jika < 8 byte: pad dengan skema deterministik
 * - jika > 8 byte: fold/XOR ke 8 byte
 * Ini memastikan panjang key input bebas tapi menghasilkan key 8-byte yang konsisten.
 */
export function normalizeDesKey(secretKey) {
  if (typeof secretKey !== 'string' || secretKey.length === 0) {
    throw new Error('Kunci rahasia (Secret Key) tidak boleh kosong.');
  }
  const raw = textEncoder.encode(secretKey);
  const key8 = new Uint8Array(8);
  // Seed sederhana agar key pendek tidak terlalu "kosong"
  for (let i = 0; i < 8; i++) key8[i] = (0x5a ^ (i * 0x31)) & 0xff;

  if (raw.length <= 8) {
    for (let i = 0; i < raw.length; i++) {
      key8[i] ^= raw[i];
      key8[(i + 3) % 8] = (key8[(i + 3) % 8] + raw[i] + i) & 0xff;
    }
  } else {
    for (let i = 0; i < raw.length; i++) {
      const idx = i % 8;
      key8[idx] ^= raw[i];
      key8[(idx + 1) % 8] = (key8[(idx + 1) % 8] + ((raw[i] ^ i) & 0xff)) & 0xff;
    }
  }

  // Diffusion ringan tambahan agar perubahan kecil key lebih terasa
  for (let i = 0; i < 8; i++) {
    key8[i] = (key8[i] ^ ((key8[(i + 7) % 8] << 1) | (key8[(i + 7) % 8] >>> 7)) ^ (i * 0x13)) & 0xff;
  }
  return key8;
}

/**
 * Key Schedule DES:
 * - PC-1: 64-bit key -> 56-bit (buang bit paritas)
 * - Split jadi C0 (28-bit) dan D0 (28-bit)
 * - Untuk tiap round 1..16: left shift C/D sesuai LEFT_SHIFTS lalu PC-2 -> 48-bit subkey
 * @param {Uint8Array} key8
 * @returns {Uint8Array[]} 16 subkey (masing-masing 6 byte = 48 bit)
 */
export function generateDESSubkeys(key8) {
  if (!(key8 instanceof Uint8Array) || key8.length !== 8) {
    throw new Error('Kunci DES harus 8 byte (64-bit).');
  }

  // PC-1 menghasilkan 56-bit (7 byte)
  const k56 = permuteBits(key8, PC1);

  let C = bytesTo28Bits(k56, 1);
  let D = bytesTo28Bits(k56, 29);

  const subkeys = [];
  for (let round = 0; round < DES_ROUNDS; round++) {
    C = leftShift28(C, LEFT_SHIFTS[round]);
    D = leftShift28(D, LEFT_SHIFTS[round]);
    const cd56 = bits28To56Bytes(C, D); // 56-bit buffer
    const k48 = permuteBits(cd56, PC2);  // 48-bit (6 byte)
    subkeys.push(k48);
  }
  return subkeys;
}

function xorBytes(a, b) {
  const out = new Uint8Array(a.length);
  for (let i = 0; i < a.length; i++) out[i] = a[i] ^ b[i];
  return out;
}

function sBoxSubstitution(input48) {
  // input48: 6 byte (48 bit) -> output 4 byte (32 bit)
  const out = new Uint8Array(4);
  let outBitPos = 1; // 1-based dalam output 32-bit

  for (let i = 0; i < 8; i++) {
    const bitOffset = i * 6; // 0-based
    const b1 = getBit(input48, bitOffset + 1);
    const b2 = getBit(input48, bitOffset + 2);
    const b3 = getBit(input48, bitOffset + 3);
    const b4 = getBit(input48, bitOffset + 4);
    const b5 = getBit(input48, bitOffset + 5);
    const b6 = getBit(input48, bitOffset + 6);

    const row = (b1 << 1) | b6; // 2-bit
    const col = (b2 << 3) | (b3 << 2) | (b4 << 1) | b5; // 4-bit
    const val = SBOXES[i][row][col] & 0x0f; // 4-bit output

    // tulis 4 bit ke output
    for (let bit = 3; bit >= 0; bit--) {
      const v = (val >> bit) & 1;
      setBit(out, outBitPos++, v);
    }
  }
  return out;
}

/**
 * Fungsi Feistel DES f(R, K):
 * - Ekspansi E: 32-bit -> 48-bit
 * - XOR dengan subkey 48-bit
 * - Substitusi S-Box (8 buah, 6-bit -> 4-bit) => 32-bit
 * - Permutasi P => 32-bit
 * @param {Uint8Array} r32 4 byte
 * @param {Uint8Array} k48 6 byte
 * @returns {Uint8Array} 4 byte
 */
export function desFeistel(r32, k48) {
  const expanded48 = permuteBits(r32, E_TABLE);
  const xored = xorBytes(expanded48, k48);
  const sboxed32 = sBoxSubstitution(xored);
  const permuted32 = permuteBits(sboxed32, P_TABLE);
  return permuted32;
}

function splitBlock64(block8) {
  return {
    left: block8.slice(0, 4),
    right: block8.slice(4, 8),
  };
}

function combineBlock64(left4, right4) {
  const out = new Uint8Array(8);
  out.set(left4, 0);
  out.set(right4, 4);
  return out;
}

/**
 * Enkripsi satu blok DES 64-bit (8 byte).
 * @param {Uint8Array} block8
 * @param {Uint8Array[]} subkeys 16 subkey @48-bit
 * @returns {Uint8Array}
 */
export function desEncryptBlock(block8, subkeys) {
  if (!(block8 instanceof Uint8Array) || block8.length !== 8) {
    throw new Error('Blok DES harus 8 byte (64-bit).');
  }
  if (!Array.isArray(subkeys) || subkeys.length !== DES_ROUNDS) {
    throw new Error('Subkey DES harus berjumlah 16.');
  }

  const ip = permuteBits(block8, IP); // 64-bit
  let { left: L, right: R } = splitBlock64(ip);

  for (let i = 0; i < DES_ROUNDS; i++) {
    const fOut = desFeistel(R, subkeys[i]);
    const newL = R;
    const newR = xorBytes(L, fOut);
    L = newL;
    R = newR;
  }

  // Setelah 16 ronde, swap (R16, L16) lalu IP^-1
  const preoutput = combineBlock64(R, L);
  return permuteBits(preoutput, IP_INV);
}

/**
 * Dekripsi satu blok DES 64-bit (8 byte).
 * DES Feistel: dekripsi = enkripsi dengan urutan subkey dibalik (K16..K1).
 * @param {Uint8Array} block8
 * @param {Uint8Array[]} subkeys 16 subkey @48-bit
 * @returns {Uint8Array}
 */
export function desDecryptBlock(block8, subkeys) {
  if (!(block8 instanceof Uint8Array) || block8.length !== 8) {
    throw new Error('Blok DES harus 8 byte (64-bit).');
  }
  if (!Array.isArray(subkeys) || subkeys.length !== DES_ROUNDS) {
    throw new Error('Subkey DES harus berjumlah 16.');
  }
  const reversed = [...subkeys].reverse();
  return desEncryptBlock(block8, reversed);
}

function xorBlocks(a, b) {
  const out = new Uint8Array(BLOCK_SIZE);
  for (let i = 0; i < BLOCK_SIZE; i++) out[i] = a[i] ^ b[i];
  return out;
}

function hasUnexpectedControlChars(bytes) {
  for (let i = 0; i < bytes.length; i++) {
    const b = bytes[i];
    if ((b < 0x20 && b !== 0x09 && b !== 0x0a && b !== 0x0d) || b === 0x7f) return true;
  }
  return false;
}

function makeDesInspectionBase(mode, ivHex, subkeys, originalByteLength, paddedByteLength, padLength) {
  return {
    algorithm: 'DES',
    algorithmLabel: 'DES (16 Putaran Feistel)',
    rounds: DES_ROUNDS,
    blockSize: DES_BLOCK_SIZE,
    mode,
    ivHex,
    keySizeBits: 64,
    subkeySizeBits: 48,
    subkeysHex: subkeys.map((k) => bytesToHex(k)),
    // Kompatibilitas dengan BlockInspector lama:
    roundKeysHex: subkeys.map((k) => bytesToHex(k)),
    originalByteLength,
    paddedByteLength,
    padLength,
    numBlocks: paddedByteLength / DES_BLOCK_SIZE,
    stepsSummary: [
      'Key Schedule: PC-1 (64→56) → Left Shift (16 ronde) → PC-2 (56→48) => K1..K16',
      'Blok: IP → 16 ronde Feistel (L = R, R = L ⊕ f(R,K)) → swap → IP⁻¹',
      'f(R,K): E (32→48) ⊕ K → S1..S8 → P (32-bit)',
    ],
    feistelNote: 'Dekripsi DES memakai urutan subkunci terbalik (K16..K1).',
  };
}

/**
 * Enkripsi teks dengan DES (ECB/CBC) + PKCS#7.
 * Menghasilkan struktur hasil yang kompatibel dengan UI yang sudah ada.
 */
export function encryptTextDES(plaintext, secretKey, mode = 'CBC') {
  if (typeof plaintext !== 'string') {
    throw new Error('Plaintext harus berupa string.');
  }
  const normalizedMode = mode === 'ECB' ? 'ECB' : 'CBC';

  const plainBytes = textEncoder.encode(plaintext);
  const { padded, padLength } = padPKCS7(plainBytes);

  const key8 = normalizeDesKey(secretKey);
  const subkeys = generateDESSubkeys(key8);

  const iv = normalizedMode === 'CBC' ? generateIV() : null;
  let prevBlock = iv;

  const ciphertextBlocks = [];
  const plaintextBlocksHex = [];
  const ciphertextBlocksHex = [];

  for (let offset = 0; offset < padded.length; offset += DES_BLOCK_SIZE) {
    const plainBlock = padded.slice(offset, offset + DES_BLOCK_SIZE);
    const blockToEncrypt = normalizedMode === 'CBC' ? xorBlocks(plainBlock, prevBlock) : plainBlock;
    const cipherBlock = desEncryptBlock(blockToEncrypt, subkeys);

    ciphertextBlocks.push(cipherBlock);
    plaintextBlocksHex.push(bytesToHex(plainBlock));
    ciphertextBlocksHex.push(bytesToHex(cipherBlock));

    if (normalizedMode === 'CBC') prevBlock = cipherBlock;
  }

  const ciphertext = new Uint8Array(ciphertextBlocks.length * DES_BLOCK_SIZE);
  ciphertextBlocks.forEach((block, i) => ciphertext.set(block, i * DES_BLOCK_SIZE));

  const inspection = {
    ...makeDesInspectionBase(normalizedMode, iv ? bytesToHex(iv) : null, subkeys, plainBytes.length, padded.length, padLength),
    plaintextBlocksHex,
    ciphertextBlocksHex,
  };

  return {
    algorithm: 'DES',
    mode: normalizedMode,
    ivHex: iv ? bytesToHex(iv) : null,
    ciphertextHex: bytesToHex(ciphertext),
    blockSize: DES_BLOCK_SIZE,
    rounds: DES_ROUNDS,
    inspection,
  };
}

/**
 * Dekripsi ciphertext DES (ECB/CBC) + PKCS#7.
 * Menghasilkan struktur hasil yang kompatibel dengan UI yang sudah ada.
 */
export function decryptTextDES(ciphertextHex, secretKey, mode = 'CBC', ivHex = null) {
  if (typeof ciphertextHex !== 'string' || ciphertextHex.length === 0) {
    throw new Error('Ciphertext Hex tidak boleh kosong.');
  }

  const normalizedMode = mode === 'ECB' ? 'ECB' : 'CBC';
  const cipherBytes = hexToBytes(ciphertextHex);

  if (cipherBytes.length === 0 || cipherBytes.length % DES_BLOCK_SIZE !== 0) {
    throw new Error('Ciphertext harus kelipatan 8 byte (64-bit per blok).');
  }
  if (normalizedMode === 'CBC' && !ivHex) {
    throw new Error('IV wajib disediakan untuk dekripsi mode CBC.');
  }

  const key8 = normalizeDesKey(secretKey);
  const subkeys = generateDESSubkeys(key8);
  const iv = normalizedMode === 'CBC' ? hexToBytes(ivHex) : null;
  if (iv && iv.length !== DES_BLOCK_SIZE) {
    throw new Error('IV DES harus 8 byte (16 karakter hex).');
  }

  let prevBlock = iv;
  const decryptedBlocks = [];
  const cipherBlocksHex = [];
  const decryptedBlocksHex = [];

  for (let offset = 0; offset < cipherBytes.length; offset += DES_BLOCK_SIZE) {
    const cipherBlock = cipherBytes.slice(offset, offset + DES_BLOCK_SIZE);
    const decryptedRawBlock = desDecryptBlock(cipherBlock, subkeys);
    const plainBlock = normalizedMode === 'CBC' ? xorBlocks(decryptedRawBlock, prevBlock) : decryptedRawBlock;

    decryptedBlocks.push(plainBlock);
    cipherBlocksHex.push(bytesToHex(cipherBlock));
    decryptedBlocksHex.push(bytesToHex(plainBlock));

    if (normalizedMode === 'CBC') prevBlock = cipherBlock;
  }

  const decryptedPadded = new Uint8Array(decryptedBlocks.length * DES_BLOCK_SIZE);
  decryptedBlocks.forEach((block, i) => decryptedPadded.set(block, i * DES_BLOCK_SIZE));

  const unpadResult = unpadPKCS7(decryptedPadded);

  const inspection = {
    ...makeDesInspectionBase(normalizedMode, ivHex || null, subkeys, unpadResult.valid ? unpadResult.data.length : 0, decryptedPadded.length, unpadResult.valid ? unpadResult.padLength : 0),
    cipherBlocksHex,
    decryptedBlocksHex,
    plaintextBlocksHex: decryptedBlocksHex, // alias untuk tampilan inspector
    paddingValid: unpadResult.valid,
    paddingError: unpadResult.reason || null,
  };

  if (!unpadResult.valid) {
    return {
      success: false,
      algorithm: 'DES',
      mode: normalizedMode,
      error: 'INVALID_PADDING',
      message: 'Kunci rahasia salah atau data rusak (padding PKCS#7 tidak valid).',
      failureReason: unpadResult.reason,
      rawDecryptedHex: bytesToHex(decryptedPadded),
      rawLossyText: textDecoderLossy.decode(decryptedPadded),
      inspection,
    };
  }

  let plaintext = '';
  let utf8Valid = true;
  try {
    plaintext = textDecoderStrict.decode(unpadResult.data);
  } catch {
    utf8Valid = false;
    plaintext = textDecoderLossy.decode(unpadResult.data);
  }

  const suspiciousChars = hasUnexpectedControlChars(unpadResult.data);
  if (!utf8Valid || suspiciousChars) {
    return {
      success: false,
      algorithm: 'DES',
      mode: normalizedMode,
      error: 'INVALID_KEY_OR_DATA',
      message: 'Kunci rahasia kemungkinan salah. Hasil dekripsi tidak membentuk UTF-8 yang valid.',
      failureReason: !utf8Valid
        ? 'Byte hasil dekripsi bukan UTF-8 yang valid (kemungkinan kunci salah).'
        : 'Hasil dekripsi mengandung karakter kontrol yang tidak wajar (kemungkinan kunci salah).',
      rawDecryptedHex: bytesToHex(decryptedPadded),
      rawLossyText: plaintext,
      inspection,
    };
  }

  return {
    success: true,
    algorithm: 'DES',
    mode: normalizedMode,
    plaintext,
    decryptedHex: bytesToHex(unpadResult.data),
    inspection,
  };
}
