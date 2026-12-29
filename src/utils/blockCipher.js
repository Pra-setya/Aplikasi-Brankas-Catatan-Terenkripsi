/**
 * Custom Symmetric 64-Bit (8-Byte) Block Cipher — Implementasi Edukatif
 *
 * Dibuat murni menggunakan operasi byte/Uint8Array bawaan JavaScript
 * TANPA menggunakan library kriptografi eksternal (tanpa crypto-js, node crypto, atau Web Crypto API).
 *
 * Spesifikasi:
 * - Ukuran Blok  : 8 byte (64-bit)
 * - Padding      : PKCS#7
 * - Jumlah Round : 4 putaran (rounds)
 * - Struktur     : SPN (Substitution-Permutation Network)
 *                  AddRoundKey (XOR) -> SubBytes (S-Box 256-byte) -> PermuteBytes (8-byte)
 * - Mode Operasi : ECB (Electronic Codebook) dan CBC (Cipher Block Chaining)
 */

export const BLOCK_SIZE = 8; // 8 byte = 64 bit per blok
export const NUM_ROUNDS = 4; // 4 putaran enkripsi/dekripsi

/**
 * Tabel S-Box 256-byte (bijektif, permutasi lengkap nilai 0x00 s.d. 0xFF).
 * Digunakan pada tahap SubBytes untuk menciptakan non-linearitas (confusion).
 */
export const S_BOX = new Uint8Array([
  0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
  0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
  0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
  0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
  0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
  0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
  0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
  0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
  0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
  0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
  0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
  0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
  0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
  0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
  0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
  0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
]);

/**
 * Inverse S-Box 256-byte yang dibangun otomatis dari S_BOX
 * sehingga INV_S_BOX[S_BOX[x]] === x untuk setiap byte x (0..255).
 */
export const INV_S_BOX = (() => {
  const inv = new Uint8Array(256);
  for (let i = 0; i < 256; i++) {
    inv[S_BOX[i]] = i;
  }
  return inv;
})();

/**
 * Pola permutasi posisi byte dalam blok 8-byte (tahap PermuteBytes untuk difusi).
 * Output indeks i mengambil byte dari input indeks PERM_TABLE[i].
 */
export const PERM_TABLE = [2, 5, 0, 7, 1, 6, 3, 4];

/**
 * Pola Inverse Permutation untuk mengembalikan urutan byte saat dekripsi.
 */
export const INV_PERM_TABLE = (() => {
  const inv = new Array(BLOCK_SIZE);
  for (let i = 0; i < BLOCK_SIZE; i++) {
    inv[PERM_TABLE[i]] = i;
  }
  return inv;
})();

// Konstanta putaran (round constants) untuk diferensiasi antar round key
const ROUND_CONSTANTS = [
  new Uint8Array([0x24, 0x3f, 0x6a, 0x88, 0x85, 0xa3, 0x08, 0xd3]),
  new Uint8Array([0x13, 0x19, 0x8a, 0x2e, 0x03, 0x70, 0x73, 0x44]),
  new Uint8Array([0xa4, 0x09, 0x38, 0x22, 0x29, 0x9f, 0x31, 0xd0]),
  new Uint8Array([0x08, 0x2e, 0xfa, 0x98, 0xec, 0x4e, 0x6c, 0x89]),
];

// Seed awal 8-byte untuk state Key Schedule
const KEY_INIT_SEED = new Uint8Array([0x6a, 0x09, 0xe6, 0x67, 0xbb, 0x67, 0xae, 0x85]);

const textEncoder = new TextEncoder();
const textDecoderStrict = new TextDecoder('utf-8', { fatal: true });
const textDecoderLossy = new TextDecoder('utf-8', { fatal: false });

/**
 * Mengonversi Uint8Array menjadi string Hexadecimal lowercase yang rapi.
 * @param {Uint8Array} bytes
 * @returns {string}
 */
export function bytesToHex(bytes) {
  let hex = '';
  for (let i = 0; i < bytes.length; i++) {
    hex += bytes[i].toString(16).padStart(2, '0');
  }
  return hex;
}

/**
 * Mengonversi string Hexadecimal menjadi Uint8Array.
 * @param {string} hex
 * @returns {Uint8Array}
 */
export function hexToBytes(hex) {
  const cleaned = hex.replace(/\s+/g, '').toLowerCase();
  if (cleaned.length % 2 !== 0 || !/^[0-9a-f]*$/.test(cleaned)) {
    throw new Error('Format string Hexadecimal tidak valid.');
  }
  const bytes = new Uint8Array(cleaned.length / 2);
  for (let i = 0; i < bytes.length; i++) {
    bytes[i] = parseInt(cleaned.slice(i * 2, i * 2 + 2), 16);
  }
  return bytes;
}

/**
 * Mengonversi Uint8Array menjadi representasi ASCII (8-bit per karakter).
 * Byte non-printable (di luar 32..126) ditampilkan sebagai '.' agar aman di UI.
 * @param {Uint8Array} bytes
 * @returns {string}
 */
export function bytesToAscii(bytes) {
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    const b = bytes[i];
    out += b >= 32 && b <= 126 ? String.fromCharCode(b) : '.';
  }
  return out;
}

/**
 * Mengonversi string Hexadecimal menjadi representasi ASCII (8-bit per karakter).
 * Byte non-printable (di luar 32..126) ditampilkan sebagai '.' agar aman di UI.
 * @param {string} hex
 * @returns {string}
 */
export function hexToAscii(hex) {
  if (!hex) return '';
  return bytesToAscii(hexToBytes(hex));
}

/**
 * Memecah data byte (atau hex) menjadi array blok hex 8-byte untuk inspeksi visual.
 * @param {Uint8Array|string} input
 * @returns {string[]} Array blok hex (masing-masing 16 karakter hex = 8 byte)
 */
export function splitIntoHexBlocks(input) {
  const hex = typeof input === 'string' ? input.replace(/\s+/g, '').toLowerCase() : bytesToHex(input);
  const blockHexLen = BLOCK_SIZE * 2;
  const blocks = [];
  for (let i = 0; i < hex.length; i += blockHexLen) {
    blocks.push(hex.slice(i, i + blockHexLen));
  }
  return blocks;
}

/**
 * Memformat string hex menjadi pasangan byte terpisah spasi (contoh: "4a 9f 10 ...").
 * @param {string} hex
 * @returns {string}
 */
export function formatHexSpaced(hex) {
  return hex.match(/.{1,2}/g)?.join(' ') ?? '';
}

/**
 * Rotasi bit ke kiri pada satu byte (8-bit circular left shift).
 * @param {number} byte Nilai 0..255
 * @param {number} shift Jumlah bit geser
 * @returns {number}
 */
function rotl8(byte, shift) {
  const s = shift & 7;
  return ((byte << s) | (byte >>> (8 - s))) & 0xff;
}

/**
 * Rotasi posisi byte ke kiri pada array 8-byte.
 * @param {Uint8Array} block
 * @param {number} positions
 * @returns {Uint8Array}
 */
function rotateBytesLeft(block, positions) {
  const out = new Uint8Array(BLOCK_SIZE);
  const shift = ((positions % BLOCK_SIZE) + BLOCK_SIZE) % BLOCK_SIZE;
  for (let i = 0; i < BLOCK_SIZE; i++) {
    out[i] = block[(i + shift) % BLOCK_SIZE];
  }
  return out;
}

/**
 * Menghasilkan Initialization Vector (IV) acak 8-byte untuk mode CBC
 * menggunakan generator pseudorandom JS murni (tanpa Web Crypto API).
 * @returns {Uint8Array}
 */
export function generateIV() {
  const iv = new Uint8Array(BLOCK_SIZE);
  let timeMix = Date.now() & 0xffffffff;
  const perfMix = typeof performance !== 'undefined' ? Math.floor(performance.now() * 1000) : 0x5a5a5a5a;

  for (let i = 0; i < BLOCK_SIZE; i++) {
    const randByte = Math.floor(Math.random() * 256);
    const timeByte = (timeMix >>> ((i % 4) * 8)) & 0xff;
    const perfByte = (perfMix >>> (((i + 2) % 4) * 8)) & 0xff;
    iv[i] = (randByte ^ timeByte ^ rotl8(perfByte, i + 1)) & 0xff;
    timeMix = (timeMix * 1664525 + 1013904223) >>> 0;
  }
  return iv;
}

/**
 * PKCS#7 Padding:
 * Menambahkan N byte bernilai N (1..8) di akhir data agar panjang total kelipatan 8 byte.
 * Jika panjang data sudah kelipatan 8, tetap ditambahkan 8 byte bernilai 0x08.
 * @param {Uint8Array} data
 * @returns {{ padded: Uint8Array, padLength: number }}
 */
export function padPKCS7(data) {
  const padLength = BLOCK_SIZE - (data.length % BLOCK_SIZE);
  const padded = new Uint8Array(data.length + padLength);
  padded.set(data, 0);
  for (let i = data.length; i < padded.length; i++) {
    padded[i] = padLength;
  }
  return { padded, padLength };
}

/**
 * PKCS#7 Unpadding:
 * Memvalidasi dan menghapus byte padding di akhir blok hasil dekripsi.
 * Mengembalikan status validasi agar kunci salah dapat terdeteksi sekaligus
 * tetap menyediakan byte mentah untuk inspeksi edukatif.
 * @param {Uint8Array} paddedData
 * @returns {{ valid: boolean, data: Uint8Array, padLength: number, reason?: string }}
 */
export function unpadPKCS7(paddedData) {
  if (paddedData.length === 0 || paddedData.length % BLOCK_SIZE !== 0) {
    return {
      valid: false,
      data: paddedData,
      padLength: 0,
      reason: 'Panjang data hasil dekripsi bukan kelipatan 8 byte.',
    };
  }

  const padLength = paddedData[paddedData.length - 1];
  if (padLength < 1 || padLength > BLOCK_SIZE) {
    return {
      valid: false,
      data: paddedData,
      padLength,
      reason: `Nilai byte padding PKCS#7 terakhir (0x${padLength.toString(16).padStart(2, '0')}) berada di luar rentang 1..8.`,
    };
  }

  for (let i = paddedData.length - padLength; i < paddedData.length; i++) {
    if (paddedData[i] !== padLength) {
      return {
        valid: false,
        data: paddedData,
        padLength,
        reason: 'Pola byte padding PKCS#7 tidak konsisten (indikasi kunci dekripsi salah).',
      };
    }
  }

  return {
    valid: true,
    data: paddedData.slice(0, paddedData.length - padLength),
    padLength,
  };
}

/**
 * Key Schedule (Pembangkitan Round Key):
 * Mengubah string Secret Key menjadi UTF-8 bytes lalu membangkitkan 4 round key
 * masing-masing sepanjang 8 byte menggunakan operasi rotasi bit, rotasi byte, dan XOR.
 * @param {string} secretKey
 * @returns {Uint8Array[]} Array berisi 4 round key masing-masing 8 byte
 */
export function generateRoundKeys(secretKey) {
  if (typeof secretKey !== 'string' || secretKey.length === 0) {
    throw new Error('Kunci rahasia (Secret Key) tidak boleh kosong.');
  }

  const keyBytes = textEncoder.encode(secretKey);
  const state = new Uint8Array(KEY_INIT_SEED);

  // Fase 1: Absorpsi seluruh byte kunci ke dalam state 8-byte (minimal 16 langkah)
  const totalSteps = Math.max(BLOCK_SIZE * 2, keyBytes.length * 2);
  for (let i = 0; i < totalSteps; i++) {
    const idx = i % BLOCK_SIZE;
    const keyByte = keyBytes[i % keyBytes.length];
    const prevByte = state[(idx + BLOCK_SIZE - 1) % BLOCK_SIZE];
    const rotatedKey = rotl8(keyByte, (i * 3 + 1) % 8);
    state[idx] = state[idx] ^ rotatedKey ^ rotl8(prevByte, 2) ^ ((i * 0x1d) & 0xff);
  }

  // Fase 2: Ekspansi menjadi 4 round key masing-masing 8 byte
  const roundKeys = [];
  for (let r = 0; r < NUM_ROUNDS; r++) {
    const rotatedBlock = rotateBytesLeft(state, r + 1);
    const rk = new Uint8Array(BLOCK_SIZE);

    for (let i = 0; i < BLOCK_SIZE; i++) {
      const bitRotated = rotl8(rotatedBlock[i], (r + i + 1) % 8);
      const neighbor = rotatedBlock[(i + 5) % BLOCK_SIZE];
      rk[i] = bitRotated ^ ROUND_CONSTANTS[r][i] ^ rotl8(neighbor, 3);
      state[i] = rk[i] ^ state[(i + 1) % BLOCK_SIZE];
    }

    roundKeys.push(rk);
  }

  return roundKeys;
}

/**
 * Operasi AddRoundKey: XOR setiap byte dalam blok 8-byte dengan round key ke-r.
 * Karena XOR bersifat involutif (A ^ K ^ K = A), fungsi yang sama dipakai untuk enkripsi & dekripsi.
 */
function addRoundKey(block, roundKey) {
  const out = new Uint8Array(BLOCK_SIZE);
  for (let i = 0; i < BLOCK_SIZE; i++) {
    out[i] = block[i] ^ roundKey[i];
  }
  return out;
}

/**
 * Operasi SubBytes: Substitusi non-linear setiap byte menggunakan tabel S-Box 256-byte.
 */
function subBytes(block) {
  const out = new Uint8Array(BLOCK_SIZE);
  for (let i = 0; i < BLOCK_SIZE; i++) {
    out[i] = S_BOX[block[i]];
  }
  return out;
}

/**
 * Operasi Inverse SubBytes: Membalikkan substitusi menggunakan tabel INV_S_BOX.
 */
function invSubBytes(block) {
  const out = new Uint8Array(BLOCK_SIZE);
  for (let i = 0; i < BLOCK_SIZE; i++) {
    out[i] = INV_S_BOX[block[i]];
  }
  return out;
}

/**
 * Operasi PermuteBytes: Menukar posisi indeks byte dalam blok 8-byte sesuai PERM_TABLE.
 */
function permuteBytes(block) {
  const out = new Uint8Array(BLOCK_SIZE);
  for (let i = 0; i < BLOCK_SIZE; i++) {
    out[i] = block[PERM_TABLE[i]];
  }
  return out;
}

/**
 * Operasi Inverse PermuteBytes: Mengembalikan posisi byte sesuai INV_PERM_TABLE.
 */
function invPermuteBytes(block) {
  const out = new Uint8Array(BLOCK_SIZE);
  for (let i = 0; i < BLOCK_SIZE; i++) {
    out[i] = block[INV_PERM_TABLE[i]];
  }
  return out;
}

/**
 * Operasi XOR dua blok 8-byte (digunakan untuk chaining pada mode CBC).
 */
function xorBlocks(a, b) {
  const out = new Uint8Array(BLOCK_SIZE);
  for (let i = 0; i < BLOCK_SIZE; i++) {
    out[i] = a[i] ^ b[i];
  }
  return out;
}

/**
 * Enkripsi satu blok 8-byte melalui 4 putaran:
 * AddRoundKey -> SubBytes -> PermuteBytes (untuk r = 0..3).
 * @param {Uint8Array} block8
 * @param {Uint8Array[]} roundKeys
 * @returns {Uint8Array}
 */
export function encryptBlock(block8, roundKeys) {
  let state = new Uint8Array(block8);
  for (let r = 0; r < NUM_ROUNDS; r++) {
    state = addRoundKey(state, roundKeys[r]);
    state = subBytes(state);
    state = permuteBytes(state);
  }
  return state;
}

/**
 * Dekripsi satu blok 8-byte secara mundur dari putaran 4 ke 1:
 * Inverse PermuteBytes -> Inverse SubBytes -> AddRoundKey (untuk r = 3..0).
 * @param {Uint8Array} block8
 * @param {Uint8Array[]} roundKeys
 * @returns {Uint8Array}
 */
export function decryptBlock(block8, roundKeys) {
  let state = new Uint8Array(block8);
  for (let r = NUM_ROUNDS - 1; r >= 0; r--) {
    state = invPermuteBytes(state);
    state = invSubBytes(state);
    state = addRoundKey(state, roundKeys[r]);
  }
  return state;
}

/**
 * Mengecek apakah byte array memiliki karakter kontrol ASCII yang tidak wajar
 * (selain tab \t, line feed \n, dan carriage return \r).
 */
function hasUnexpectedControlChars(bytes) {
  for (let i = 0; i < bytes.length; i++) {
    const b = bytes[i];
    if ((b < 0x20 && b !== 0x09 && b !== 0x0a && b !== 0x0d) || b === 0x7f) {
      return true;
    }
  }
  return false;
}

/**
 * Enkripsi Teks Lengkap (Mode ECB atau CBC):
 * 1. Konversi plaintext UTF-8 ke byte array.
 * 2. Terapkan PKCS#7 padding menjadi kelipatan 8 byte.
 * 3. Bangkitkan 4 round key dari secretKey.
 * 4. Jika CBC, bangkitkan IV acak 8 byte dan lakukan XOR chaining antar blok.
 * 5. Kembalikan ciphertext Hex, IV Hex, dan detail blok untuk inspeksi.
 *
 * @param {string} plaintext
 * @param {string} secretKey
 * @param {'CBC'|'ECB'} mode
 */
export function encryptText(plaintext, secretKey, mode = 'CBC') {
  const normalizedMode = mode.toUpperCase();
  if (normalizedMode !== 'CBC' && normalizedMode !== 'ECB') {
    throw new Error(`Mode operasi tidak didukung: ${mode}`);
  }

  const rawBytes = textEncoder.encode(plaintext);
  const { padded, padLength } = padPKCS7(rawBytes);
  const roundKeys = generateRoundKeys(secretKey);

  const numBlocks = padded.length / BLOCK_SIZE;
  const ciphertextBytes = new Uint8Array(padded.length);
  const ivBytes = normalizedMode === 'CBC' ? generateIV() : null;

  const plaintextBlocksHex = [];
  const ciphertextBlocksHex = [];
  let prevCipherBlock = ivBytes;

  for (let b = 0; b < numBlocks; b++) {
    const offset = b * BLOCK_SIZE;
    const plainBlock = padded.slice(offset, offset + BLOCK_SIZE);
    plaintextBlocksHex.push(bytesToHex(plainBlock));

    const inputBlock = normalizedMode === 'CBC' ? xorBlocks(plainBlock, prevCipherBlock) : plainBlock;
    const cipherBlock = encryptBlock(inputBlock, roundKeys);

    ciphertextBytes.set(cipherBlock, offset);
    ciphertextBlocksHex.push(bytesToHex(cipherBlock));

    if (normalizedMode === 'CBC') {
      prevCipherBlock = cipherBlock;
    }
  }

  return {
    algorithm: 'CUSTOM_SPN',
    mode: normalizedMode,
    ciphertextHex: bytesToHex(ciphertextBytes),
    ivHex: ivBytes ? bytesToHex(ivBytes) : '',
    inspection: {
      algorithm: 'CUSTOM_SPN',
      algorithmLabel: 'Custom SPN (4 Putaran)',
      blockSize: BLOCK_SIZE,
      rounds: NUM_ROUNDS,
      originalByteLength: rawBytes.length,
      paddedByteLength: padded.length,
      padLength,
      numBlocks,
      ivHex: ivBytes ? bytesToHex(ivBytes) : null,
      roundKeysHex: roundKeys.map((rk) => bytesToHex(rk)),
      plaintextBlocksHex,
      ciphertextBlocksHex,
      stepsSummary: [
        'Key Schedule: absorpsi UTF-8 key → 4 round key (8 byte)',
        'Tiap ronde: AddRoundKey (XOR) → SubBytes (S-Box) → PermuteBytes',
      ],
    },
  };
}

/**
 * Dekripsi Ciphertext Hex Lengkap (Mode ECB atau CBC):
 * 1. Konversi ciphertextHex (dan ivHex jika CBC) menjadi Uint8Array.
 * 2. Bangkitkan 4 round key dari secretKey.
 * 3. Dekripsi setiap blok 8-byte dan lakukan unchaining CBC jika mode CBC.
 * 4. Validasi & hapus PKCS#7 padding serta validasi UTF-8.
 * 5. Jika kunci salah, kembalikan status `success: false` beserta data mentah (hex & raw text)
 *    untuk memperlihatkan efek enkripsi block cipher.
 *
 * @param {string} ciphertextHex
 * @param {string} secretKey
 * @param {'CBC'|'ECB'} mode
 * @param {string} ivHex
 */
export function decryptText(ciphertextHex, secretKey, mode = 'CBC', ivHex = '') {
  const normalizedMode = mode.toUpperCase();
  if (normalizedMode !== 'CBC' && normalizedMode !== 'ECB') {
    throw new Error(`Mode operasi tidak didukung: ${mode}`);
  }

  const cipherBytes = hexToBytes(ciphertextHex);
  if (cipherBytes.length === 0 || cipherBytes.length % BLOCK_SIZE !== 0) {
    throw new Error('Panjang ciphertext tidak valid (harus kelipatan 8 byte / 16 karakter hex).');
  }

  let ivBytes = null;
  if (normalizedMode === 'CBC') {
    if (!ivHex) {
      throw new Error('IV wajib disediakan untuk dekripsi mode CBC.');
    }
    ivBytes = hexToBytes(ivHex);
    if (ivBytes.length !== BLOCK_SIZE) {
      throw new Error('Panjang IV untuk mode CBC harus tepat 8 byte (16 karakter hex).');
    }
  }

  const roundKeys = generateRoundKeys(secretKey);
  const numBlocks = cipherBytes.length / BLOCK_SIZE;
  const paddedPlainBytes = new Uint8Array(cipherBytes.length);

  const ciphertextBlocksHex = [];
  const decryptedBlocksHex = [];
  let prevCipherBlock = ivBytes;

  for (let b = 0; b < numBlocks; b++) {
    const offset = b * BLOCK_SIZE;
    const cipherBlock = cipherBytes.slice(offset, offset + BLOCK_SIZE);
    ciphertextBlocksHex.push(bytesToHex(cipherBlock));

    const decryptedRawBlock = decryptBlock(cipherBlock, roundKeys);
    const plainBlock =
      normalizedMode === 'CBC' ? xorBlocks(decryptedRawBlock, prevCipherBlock) : decryptedRawBlock;

    paddedPlainBytes.set(plainBlock, offset);
    decryptedBlocksHex.push(bytesToHex(plainBlock));

    if (normalizedMode === 'CBC') {
      prevCipherBlock = cipherBlock;
    }
  }

  const unpadResult = unpadPKCS7(paddedPlainBytes);
  const rawHex = bytesToHex(paddedPlainBytes);
  const rawLossyText = textDecoderLossy.decode(unpadResult.valid ? unpadResult.data : paddedPlainBytes);

  let decodedPlaintext = '';
  let utf8Valid = false;
  let failureReason = unpadResult.reason || '';

  if (unpadResult.valid) {
    try {
      const candidate = textDecoderStrict.decode(unpadResult.data);
      if (hasUnexpectedControlChars(unpadResult.data)) {
        utf8Valid = false;
        failureReason = 'Byte hasil dekripsi mengandung karakter kontrol biner tidak valid (kunci tidak sesuai).';
      } else {
        decodedPlaintext = candidate;
        utf8Valid = true;
      }
    } catch {
      utf8Valid = false;
      failureReason = 'Urutan byte hasil dekripsi bukan teks UTF-8 yang valid (kunci tidak sesuai).';
    }
  }

  const success = unpadResult.valid && utf8Valid;

  return {
    success,
    algorithm: 'CUSTOM_SPN',
    plaintext: success ? decodedPlaintext : '',
    failureReason: success ? '' : failureReason,
    rawDecryptedHex: rawHex,
    rawLossyText,
    inspection: {
      algorithm: 'CUSTOM_SPN',
      algorithmLabel: 'Custom SPN (4 Putaran)',
      blockSize: BLOCK_SIZE,
      rounds: NUM_ROUNDS,
      paddedByteLength: paddedPlainBytes.length,
      unpaddedByteLength: unpadResult.valid ? unpadResult.data.length : paddedPlainBytes.length,
      padLength: unpadResult.valid ? unpadResult.padLength : null,
      paddingValid: unpadResult.valid,
      numBlocks,
      ivHex: ivBytes ? bytesToHex(ivBytes) : null,
      roundKeysHex: roundKeys.map((rk) => bytesToHex(rk)),
      ciphertextBlocksHex,
      decryptedBlocksHex,
    },
  };
}
