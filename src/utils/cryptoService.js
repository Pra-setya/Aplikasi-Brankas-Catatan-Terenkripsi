/**
 * Dispatcher algoritma enkripsi:
 * - CUSTOM_SPN : Custom 64-bit Block Cipher (SPN 4 ronde)
 * - DES        : Data Encryption Standard (16 ronde Feistel)
 *
 * Catatan lama yang tidak memiliki field `algorithm` dianggap CUSTOM_SPN (kompatibilitas mundur).
 */

import { encryptText as encryptCustomSPN, decryptText as decryptCustomSPN } from './blockCipher';
import { encryptTextDES, decryptTextDES } from './des';

export const ALGORITHMS = {
  CUSTOM_SPN: 'CUSTOM_SPN',
  DES: 'DES',
};

export function normalizeAlgorithm(alg) {
  return alg === 'DES' ? 'DES' : 'CUSTOM_SPN';
}

export function getAlgorithmLabel(alg) {
  const norm = normalizeAlgorithm(alg);
  return norm === 'DES' ? 'DES' : 'Custom SPN';
}

export function getAlgorithmBadgeColor(alg) {
  const norm = normalizeAlgorithm(alg);
  return norm === 'DES'
    ? 'bg-violet-500/15 text-violet-300 border-violet-500/30'
    : 'bg-sky-500/15 text-sky-300 border-sky-500/30';
}

export function encryptText(plaintext, secretKey, mode = 'CBC', algorithm = 'CUSTOM_SPN') {
  const alg = normalizeAlgorithm(algorithm);
  return alg === 'DES'
    ? encryptTextDES(plaintext, secretKey, mode)
    : encryptCustomSPN(plaintext, secretKey, mode);
}

export function decryptText(ciphertextHex, secretKey, mode = 'CBC', ivHex = '', algorithm = 'CUSTOM_SPN') {
  const alg = normalizeAlgorithm(algorithm);
  return alg === 'DES'
    ? decryptTextDES(ciphertextHex, secretKey, mode, ivHex)
    : decryptCustomSPN(ciphertextHex, secretKey, mode, ivHex);
}
