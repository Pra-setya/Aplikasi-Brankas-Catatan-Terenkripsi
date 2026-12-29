/**
 * Layanan kriptografi aplikasi.
 * Algoritma tunggal: DES (Data Encryption Standard, 16 ronde Feistel).
 */

import { encryptTextDES, decryptTextDES } from './des';

export const ALGORITHMS = {
  DES: 'DES',
};

export function normalizeAlgorithm() {
  return 'DES';
}

export function getAlgorithmLabel() {
  return 'DES';
}

export function getAlgorithmBadgeColor() {
  return 'bg-violet-500/15 text-violet-300 border-violet-500/30';
}

export function encryptText(plaintext, secretKey, mode = 'CBC') {
  return encryptTextDES(plaintext, secretKey, mode);
}

export function decryptText(ciphertextHex, secretKey, mode = 'CBC', ivHex = '') {
  return decryptTextDES(ciphertextHex, secretKey, mode, ivHex);
}
