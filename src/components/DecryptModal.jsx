import React, { useState, useEffect } from 'react';
import {
  X,
  Unlock,
  KeyRound,
  Eye,
  EyeOff,
  CheckCircle2,
  AlertTriangle,
  ShieldAlert,
  Copy,
  Check,
} from 'lucide-react';
import { formatHexSpaced } from '../utils/blockCipher';
import { decryptText, getAlgorithmLabel, getAlgorithmBadgeColor } from '../utils/cryptoService';
import BlockInspector from './BlockInspector';

/**
 * Komponen DecryptModal:
 * Modal dekripsi catatan terenkripsi. Menampilkan metadata catatan, ciphertext lengkap,
 * form input Secret Key, hasil dekripsi valid, atau peringatan jika kunci salah
 * beserta byte/teks mentah hasil dekripsi block cipher.
 */
export default function DecryptModal({ note, onClose }) {
  const [secretKey, setSecretKey] = useState('');
  const [showKey, setShowKey] = useState(false);
  const [result, setResult] = useState(null);
  const [inputError, setInputError] = useState('');
  const [copiedPlain, setCopiedPlain] = useState(false);

  useEffect(() => {
    setSecretKey('');
    setShowKey(false);
    setResult(null);
    setInputError('');
    setCopiedPlain(false);
  }, [note?.id]);

  if (!note) return null;

  const handleDecrypt = (e) => {
    e.preventDefault();
    setInputError('');
    setCopiedPlain(false);

    if (!secretKey) {
      setInputError('Masukkan Kunci Rahasia (Secret Key) terlebih dahulu.');
      return;
    }

    try {
      const dec = decryptText(note.ciphertextHex, secretKey, note.mode, note.ivHex, note.algorithm);
      setResult(dec);
    } catch (err) {
      setInputError(err.message || 'Gagal menjalankan proses dekripsi.');
    }
  };

  const handleCopyPlaintext = async () => {
    if (!result?.plaintext) return;
    try {
      await navigator.clipboard.writeText(result.plaintext);
      setCopiedPlain(true);
      setTimeout(() => setCopiedPlain(false), 2000);
    } catch {
      // Abaikan jika clipboard ditolak
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-950/80 backdrop-blur-sm"
      role="dialog"
      aria-modal="true"
      aria-labelledby="decrypt-modal-title"
    >
      <div className="w-full max-w-2xl max-h-[90vh] flex flex-col rounded-2xl border border-slate-700/80 bg-slate-900 shadow-2xl overflow-hidden">
        {/* Header Modal */}
        <div className="px-6 py-4 border-b border-slate-800 flex items-center justify-between bg-slate-900/95">
          <div className="flex items-center gap-2.5">
            <div className="p-2 rounded-lg bg-cyan-500/15 border border-cyan-500/30 text-cyan-400">
              <Unlock className="w-4 h-4" />
            </div>
            <div>
              <h3 id="decrypt-modal-title" className="text-base font-semibold text-slate-100">
                Dekripsi Catatan: {note.title}
              </h3>
              <p className="text-xs text-slate-400 flex flex-wrap items-center gap-2 mt-1">
                <span>Kategori: {note.category}</span>
                <span className={`inline-flex px-2 py-0.5 rounded border font-medium ${getAlgorithmBadgeColor(note.algorithm)}`}>
                  {getAlgorithmLabel(note.algorithm)}
                </span>
                <span>Mode: <span className="font-mono text-cyan-300">{note.mode}</span></span>
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Tutup modal dekripsi"
            className="p-2 rounded-lg text-slate-400 hover:text-slate-100 hover:bg-slate-800 transition-colors cursor-pointer"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        {/* Body Modal */}
        <div className="p-6 overflow-y-auto space-y-5">
          {/* Metadata & Ciphertext Lengkap */}
          <div className="rounded-xl bg-slate-950/80 border border-slate-800 p-4 space-y-3 text-xs">
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div>
                <span className="text-slate-500 block mb-0.5">Waktu Dibuat</span>
                <span className="text-slate-200">
                  {new Intl.DateTimeFormat('id-ID', {
                    dateStyle: 'full',
                    timeStyle: 'short',
                  }).format(new Date(note.createdAt))}
                </span>
              </div>
              <div>
                <span className="text-slate-500 block mb-0.5">Initialization Vector (IV)</span>
                <span className="font-mono text-amber-300 break-all">
                  {note.mode === 'CBC' && note.ivHex
                    ? formatHexSpaced(note.ivHex)
                    : '— (Mode ECB tidak memakai IV)'}
                </span>
              </div>
            </div>

            <div className="border-t border-slate-800 pt-2.5">
              <span className="text-slate-500 block mb-1">
                Ciphertext Lengkap (Hexadecimal — {note.ciphertextHex.length / 2} Byte):
              </span>
              <div className="max-h-28 overflow-y-auto rounded-lg bg-slate-900 border border-slate-800 p-2.5 font-mono text-cyan-300 break-all leading-relaxed">
                {formatHexSpaced(note.ciphertextHex)}
              </div>
            </div>
          </div>

          {/* Form Input Kunci Dekripsi */}
          <form onSubmit={handleDecrypt} className="space-y-3">
            <label htmlFor="decrypt-secret-key" className="block text-xs font-medium text-slate-300">
              Masukkan Kunci Rahasia (Secret Key) untuk Membuka Catatan
            </label>
            <div className="flex flex-col sm:flex-row gap-2.5">
              <div className="relative flex-1">
                <KeyRound className="w-4 h-4 text-slate-500 absolute left-3.5 top-1/2 -translate-y-1/2" />
                <input
                  id="decrypt-secret-key"
                  type={showKey ? 'text' : 'password'}
                  value={secretKey}
                  onChange={(e) => setSecretKey(e.target.value)}
                  placeholder="Masukkan Secret Key..."
                  autoFocus
                  className="w-full rounded-xl bg-slate-950 border border-slate-700/80 pl-10 pr-11 py-2.5 text-sm text-slate-100 placeholder:text-slate-500 focus:outline-none focus:border-cyan-500 focus:ring-1 focus:ring-cyan-500 font-mono"
                />
                <button
                  type="button"
                  onClick={() => setShowKey((prev) => !prev)}
                  aria-label={showKey ? 'Sembunyikan kunci' : 'Tampilkan kunci'}
                  className="absolute right-2.5 top-1/2 -translate-y-1/2 p-1.5 rounded-lg text-slate-400 hover:text-slate-200 hover:bg-slate-800 cursor-pointer"
                >
                  {showKey ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                </button>
              </div>
              <button
                type="submit"
                className="px-5 py-2.5 rounded-xl bg-cyan-600 hover:bg-cyan-500 text-white text-sm font-semibold transition-colors cursor-pointer shrink-0"
              >
                Dekripsi Sekarang
              </button>
            </div>

            {inputError && (
              <div className="flex items-center gap-2 text-xs text-rose-300 bg-rose-500/10 border border-rose-500/30 rounded-lg px-3 py-2">
                <AlertTriangle className="w-4 h-4 shrink-0" />
                <span>{inputError}</span>
              </div>
            )}
          </form>

          {/* Hasil Dekripsi */}
          {result && (
            <div className="space-y-4">
              {result.success ? (
                <div className="rounded-xl border border-emerald-500/40 bg-emerald-500/10 p-4 space-y-2.5">
                  <div className="flex items-center justify-between gap-2">
                    <div className="flex items-center gap-2 text-emerald-300 text-sm font-semibold">
                      <CheckCircle2 className="w-4 h-4" />
                      <span>Dekripsi Berhasil — Kunci Sesuai &amp; Padding PKCS#7 Valid</span>
                    </div>
                    <button
                      type="button"
                      onClick={handleCopyPlaintext}
                      className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-emerald-500/20 hover:bg-emerald-500/30 text-emerald-200 text-xs font-medium cursor-pointer"
                    >
                      {copiedPlain ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
                      <span>{copiedPlain ? 'Tersalin' : 'Salin Isi'}</span>
                    </button>
                  </div>
                  <div className="rounded-lg bg-slate-950/90 border border-emerald-500/20 p-3.5 text-sm text-slate-100 whitespace-pre-wrap break-words leading-relaxed">
                    {result.plaintext}
                  </div>
                </div>
              ) : (
                <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 p-4 space-y-3">
                  <div className="flex items-start gap-2.5 text-rose-300">
                    <ShieldAlert className="w-5 h-5 shrink-0 mt-0.5" />
                    <div>
                      <div className="text-sm font-semibold">
                        Kunci Rahasia Tidak Sesuai!
                      </div>
                      <p className="text-xs text-rose-200/90 mt-0.5">
                        {result.failureReason}
                      </p>
                    </div>
                  </div>

                  {/* Tampilkan Byte/Teks Mentah untuk Edukasi Efek Block Cipher */}
                  <div className="space-y-2 text-xs">
                    <div>
                      <span className="text-rose-200/80 font-medium block mb-1">
                        Hasil Byte Mentah Dekripsi (Hex):
                      </span>
                      <div className="rounded-lg bg-slate-950/90 border border-rose-500/25 p-2.5 font-mono text-rose-200 break-all">
                        {formatHexSpaced(result.rawDecryptedHex)}
                      </div>
                    </div>
                    <div>
                      <span className="text-rose-200/80 font-medium block mb-1">
                        Representasi Teks Mentah (Acak / Rusak):
                      </span>
                      <div className="rounded-lg bg-slate-950/90 border border-rose-500/25 p-2.5 font-mono text-amber-200/90 break-all whitespace-pre-wrap">
                        {result.rawLossyText || '(kosong)'}
                      </div>
                    </div>
                  </div>
                </div>
              )}

              {/* Panel Inspeksi Proses Blok Dekripsi */}
              <BlockInspector
                inspection={result.inspection}
                mode={note.mode}
                algorithm={note.algorithm}
                type="decrypt"
                defaultOpen={false}
                title="Lihat Detail Blok (Proses Dekripsi)"
              />
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
