import React, { useState } from 'react';
import {
  LockKeyhole,
  Unlock,
  Copy,
  Check,
  Trash2,
  Clock,
  Shield,
  FileLock2,
  Cpu,
} from 'lucide-react';
import { formatHexSpaced } from '../utils/blockCipher';
import { getAlgorithmLabel, getAlgorithmBadgeColor } from '../utils/cryptoService';

const CATEGORY_STYLES = {
  'Akun & Password': 'bg-indigo-500/15 text-indigo-300 border-indigo-500/30',
  'Catatan Pribadi': 'bg-cyan-500/15 text-cyan-300 border-cyan-500/30',
  'Keuangan': 'bg-amber-500/15 text-amber-300 border-amber-500/30',
  'Lainnya': 'bg-slate-700/40 text-slate-300 border-slate-600/50',
};

function formatTimestamp(isoString) {
  try {
    return new Intl.DateTimeFormat('id-ID', {
      dateStyle: 'medium',
      timeStyle: 'short',
    }).format(new Date(isoString));
  } catch {
    return isoString;
  }
}

/**
 * Komponen VaultList:
 * Menampilkan daftar catatan yang tersimpan di localStorage dalam kondisi terenkripsi
 * lengkap dengan metadata, IV (untuk mode CBC), dan cuplikan Ciphertext Hex.
 */
export default function VaultList({ notes, onOpenDecrypt, onDeleteNote }) {
  const [copiedId, setCopiedId] = useState(null);

  const handleCopyCiphertext = async (note) => {
    try {
      await navigator.clipboard.writeText(note.ciphertextHex);
      setCopiedId(note.id);
      setTimeout(() => {
        setCopiedId((prev) => (prev === note.id ? null : prev));
      }, 2000);
    } catch {
      // Fallback jika clipboard API tidak tersedia
      const textarea = document.createElement('textarea');
      textarea.value = note.ciphertextHex;
      document.body.appendChild(textarea);
      textarea.select();
      document.execCommand('copy');
      document.body.removeChild(textarea);
      setCopiedId(note.id);
      setTimeout(() => {
        setCopiedId((prev) => (prev === note.id ? null : prev));
      }, 2000);
    }
  };

  return (
    <section className="rounded-2xl border border-slate-800 bg-slate-900/80 backdrop-blur-sm shadow-xl overflow-hidden flex flex-col">
      <div className="px-6 py-4 border-b border-slate-800 bg-slate-900/90 flex items-center justify-between">
        <div className="flex items-center gap-2.5">
          <div className="p-2 rounded-lg bg-cyan-500/15 border border-cyan-500/30 text-cyan-400">
            <LockKeyhole className="w-4 h-4" />
          </div>
          <div>
            <h2 className="text-base font-semibold text-slate-100">
              Brankas Catatan Terenkripsi
            </h2>
            <p className="text-xs text-slate-400">
              Data tersimpan di <code className="text-cyan-300">localStorage</code> dalam bentuk Ciphertext Hex
            </p>
          </div>
        </div>
        <span className="text-xs font-mono px-2.5 py-1 rounded-full bg-slate-800 text-slate-300 border border-slate-700">
          {notes.length} Catatan
        </span>
      </div>

      <div className="p-6 flex-1">
        {notes.length === 0 ? (
          <div className="flex flex-col items-center justify-center text-center py-14 px-4 border border-dashed border-slate-800 rounded-xl bg-slate-950/40">
            <div className="p-3.5 rounded-full bg-slate-900 border border-slate-800 text-slate-500 mb-3">
              <FileLock2 className="w-7 h-7" />
            </div>
            <h3 className="text-sm font-semibold text-slate-200 mb-1">
              Brankas Masih Kosong
            </h3>
            <p className="text-xs text-slate-400 max-w-sm">
              Tambahkan catatan rahasia melalui formulir di samping.               Seluruh isi catatan akan dienkripsi dengan Custom SPN (4 putaran) atau DES (16 putaran) sebelum disimpan.
            </p>
          </div>
        ) : (
          <div className="space-y-4">
            {notes.map((note) => {
              const catStyle = CATEGORY_STYLES[note.category] || CATEGORY_STYLES['Lainnya'];
              const isTruncated = note.ciphertextHex.length > 48;
              const snippetHex = isTruncated
                ? note.ciphertextHex.slice(0, 48)
                : note.ciphertextHex;

              return (
                <article
                  key={note.id}
                  className="rounded-xl border border-slate-800 bg-slate-950/70 hover:border-slate-700 transition-colors p-4 space-y-3"
                >
                  {/* Header Kartu */}
                  <div className="flex flex-wrap items-start justify-between gap-2">
                    <div className="space-y-1">
                      <h3 className="text-sm font-semibold text-slate-100">
                        {note.title}
                      </h3>
                      <div className="flex flex-wrap items-center gap-2 text-xs">
                        <span className={`px-2 py-0.5 rounded-md border text-[11px] font-medium ${catStyle}`}>
                          {note.category}
                        </span>
                        <span className="flex items-center gap-1 text-slate-400 text-[11px]">
                          <Clock className="w-3 h-3" />
                          {formatTimestamp(note.createdAt)}
                        </span>
                      </div>
                    </div>

                    <div className="flex flex-wrap items-center gap-1.5">
                      {/* Badge Algoritma (Custom SPN / DES) */}
                      <span
                        className={`inline-flex items-center gap-1 px-2.5 py-1 rounded-lg text-xs font-semibold border ${getAlgorithmBadgeColor(note.algorithm)}`}
                      >
                        <Cpu className="w-3 h-3" />
                        {getAlgorithmLabel(note.algorithm)}
                      </span>
                      {/* Badge Mode Operasi (CBC / ECB) */}
                      <span
                        className={`inline-flex items-center gap-1 px-2.5 py-1 rounded-lg text-xs font-mono font-semibold border ${
                          note.mode === 'CBC'
                            ? 'bg-emerald-500/10 text-emerald-300 border-emerald-500/30'
                            : 'bg-amber-500/10 text-amber-300 border-amber-500/30'
                        }`}
                      >
                        <Shield className="w-3 h-3" />
                        {note.mode}
                      </span>
                    </div>
                  </div>

                  {/* Bukti Data Terenkripsi (IV & Ciphertext) */}
                  <div className="rounded-lg bg-slate-900/90 border border-slate-800/90 p-3 space-y-2 text-xs font-mono">
                    <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-1">
                      <span className="text-slate-500">IV (Hex):</span>
                      {note.mode === 'CBC' && note.ivHex ? (
                        <span className="text-amber-300 break-all">
                          {formatHexSpaced(note.ivHex)}
                        </span>
                      ) : (
                        <span className="text-slate-500 italic">— (Mode ECB)</span>
                      )}
                    </div>
                    <div className="border-t border-slate-800/80 pt-2">
                      <div className="flex items-center justify-between text-slate-500 mb-1">
                        <span>Ciphertext (Hex):</span>
                        <span className="text-[11px] text-slate-500">
                          {note.ciphertextHex.length / 2} byte ({Math.ceil(note.ciphertextHex.length / 16)} blok)
                        </span>
                      </div>
                      <div className="text-cyan-300 break-all leading-relaxed">
                        {formatHexSpaced(snippetHex)}
                        {isTruncated && <span className="text-slate-500"> ...</span>}
                      </div>
                    </div>
                  </div>

                  {/* Tombol Aksi */}
                  <div className="flex flex-wrap items-center gap-2 pt-1">
                    <button
                      type="button"
                      onClick={() => onOpenDecrypt(note)}
                      className="flex-1 sm:flex-none inline-flex items-center justify-center gap-1.5 px-3.5 py-2 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-white text-xs font-semibold transition-colors cursor-pointer"
                    >
                      <Unlock className="w-3.5 h-3.5" />
                      <span>Buka / Dekripsi</span>
                    </button>

                    <button
                      type="button"
                      onClick={() => handleCopyCiphertext(note)}
                      className="inline-flex items-center justify-center gap-1.5 px-3 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs font-medium border border-slate-700 transition-colors cursor-pointer"
                    >
                      {copiedId === note.id ? (
                        <>
                          <Check className="w-3.5 h-3.5 text-emerald-400" />
                          <span className="text-emerald-300">Tersalin</span>
                        </>
                      ) : (
                        <>
                          <Copy className="w-3.5 h-3.5" />
                          <span>Salin Ciphertext</span>
                        </>
                      )}
                    </button>

                    <button
                      type="button"
                      onClick={() => onDeleteNote(note.id)}
                      className="inline-flex items-center justify-center gap-1.5 px-3 py-2 rounded-lg bg-rose-500/10 hover:bg-rose-500/20 text-rose-300 text-xs font-medium border border-rose-500/25 transition-colors cursor-pointer ml-auto"
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                      <span>Hapus</span>
                    </button>
                  </div>
                </article>
              );
            })}
          </div>
        )}
      </div>
    </section>
  );
}
