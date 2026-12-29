import React, { useState } from 'react';
import { Layers, ChevronDown, ChevronUp, KeyRound, Binary, CheckCircle2, AlertTriangle } from 'lucide-react';
import { formatHexSpaced, hexToAscii } from '../utils/blockCipher';

/**
 * Komponen BlockInspector:
 * Menampilkan rincian teknis proses Block Cipher per blok 8-byte (64-bit),
 * termasuk jumlah blok, byte padding PKCS#7, nilai IV (jika CBC), subkunci,
 * serta pemecahan blok dalam format Hex dan ASCII (8-bit/karakter).
 */
export default function BlockInspector({
  inspection,
  mode,
  algorithm,
  type = 'encrypt', // 'encrypt' | 'decrypt'
  defaultOpen = false,
  title = 'Lihat Detail Blok',
}) {
  const [isOpen, setIsOpen] = useState(defaultOpen);

  if (!inspection) return null;

  const isEncrypt = type === 'encrypt';
  const sourceBlocks = isEncrypt ? inspection.plaintextBlocksHex : inspection.decryptedBlocksHex;
  const cipherBlocks = inspection.ciphertextBlocksHex || [];

  const algorithmLabel = inspection.algorithmLabel || 'DES (16 Putaran Feistel)';
  const stepsText = isEncrypt
    ? 'IP → L0/R0 → 16 ronde Feistel (subkunci K1 → K16) → L16/R16 → IP⁻¹'
    : 'IP → L0/R0 → 16 ronde Feistel (subkunci K16 → K1) → L16/R16 → IP⁻¹';

  return (
    <div className="rounded-xl border border-slate-700/80 bg-slate-900/70 overflow-hidden">
      <button
        type="button"
        onClick={() => setIsOpen((prev) => !prev)}
        className="w-full flex items-center justify-between px-4 py-3 text-left text-sm font-medium text-slate-200 hover:bg-slate-800/70 transition-colors cursor-pointer"
      >
        <span className="flex items-center gap-2">
          <Layers className="w-4 h-4 text-cyan-400" />
          <span>{title}</span>
          <span className="text-xs px-2 py-0.5 rounded-full bg-cyan-500/15 text-cyan-300 border border-cyan-500/30 font-mono">
            {inspection.numBlocks} Blok × 8 Byte
          </span>
        </span>
        {isOpen ? (
          <ChevronUp className="w-4 h-4 text-slate-400" />
        ) : (
          <ChevronDown className="w-4 h-4 text-slate-400" />
        )}
      </button>

      {isOpen && (
        <div className="px-4 pb-4 pt-2 border-t border-slate-800 space-y-4 text-xs">
          {/* Ringkasan Parameter Blok */}
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-2.5">
            <div className="rounded-lg bg-slate-950/80 border border-slate-800 p-2.5">
              <div className="text-slate-400 mb-0.5">Jumlah Blok (8-byte)</div>
              <div className="text-sm font-semibold text-slate-100 font-mono">
                {inspection.numBlocks} Blok
              </div>
            </div>

            <div className="rounded-lg bg-slate-950/80 border border-slate-800 p-2.5">
              <div className="text-slate-400 mb-0.5">Padding PKCS#7</div>
              {isEncrypt ? (
                <div className="text-sm font-semibold text-emerald-300 font-mono">
                  +{inspection.padLength} byte (0x{inspection.padLength.toString(16).padStart(2, '0')})
                </div>
              ) : (
                <div className="flex items-center gap-1 text-sm font-semibold font-mono">
                  {inspection.paddingValid ? (
                    <span className="text-emerald-300 flex items-center gap-1">
                      <CheckCircle2 className="w-3.5 h-3.5" />
                      {inspection.padLength} byte
                    </span>
                  ) : (
                    <span className="text-rose-400 flex items-center gap-1">
                      <AlertTriangle className="w-3.5 h-3.5" />
                      Tidak valid
                    </span>
                  )}
                </div>
              )}
            </div>

            <div className="rounded-lg bg-slate-950/80 border border-slate-800 p-2.5">
              <div className="text-slate-400 mb-0.5">Total Ukuran Data</div>
              <div className="text-sm font-semibold text-slate-100 font-mono">
                {isEncrypt
                  ? `${inspection.originalByteLength} → ${inspection.paddedByteLength} B`
                  : `${inspection.paddedByteLength} B`}
              </div>
            </div>

            <div className="rounded-lg bg-slate-950/80 border border-slate-800 p-2.5">
              <div className="text-slate-400 mb-0.5">Algoritma, Mode & Putaran</div>
              <div className="text-sm font-semibold text-cyan-300 font-mono">
                DES • {mode} • {inspection.rounds}R
              </div>
            </div>
          </div>

          {/* Ringkasan Algoritma & Tahapan Proses */}
          <div className="rounded-lg border p-3 bg-violet-500/5 border-violet-500/25">
            <div className="flex items-center justify-between flex-wrap gap-2 mb-1.5">
              <span className="font-semibold text-slate-100">
                Algoritma: <span className="text-violet-300">{algorithmLabel}</span>
              </span>
              <span className="text-[11px] font-mono text-slate-400">
                Blok 64-bit • Key 64-bit • 16 subkunci 48-bit
              </span>
            </div>
            <div className="text-[11px] font-mono text-slate-300 leading-relaxed break-words">
              {stepsText}
            </div>
            {inspection.stepsSummary && inspection.stepsSummary.length > 0 && (
              <ul className="mt-1.5 space-y-0.5 text-[11px] text-slate-400 list-disc list-inside">
                {inspection.stepsSummary.map((step, i) => (
                  <li key={i}>{step}</li>
                ))}
              </ul>
            )}
          </div>

          {/* Nilai IV untuk Mode CBC */}
          <div className="rounded-lg bg-slate-950/80 border border-slate-800 p-3">
            <div className="flex items-center justify-between mb-1">
              <span className="text-slate-400 font-medium">
                Initialization Vector (IV) — 8 Byte
              </span>
              <span className="text-[11px] text-slate-500 font-mono">
                {mode === 'CBC' ? 'Acak per catatan' : 'Tidak dipakai pada ECB'}
              </span>
            </div>
            {mode === 'CBC' && inspection.ivHex ? (
              <div className="space-y-1">
                <div className="font-mono text-amber-300 tracking-wider break-all">
                  <span className="text-slate-500 mr-2">Hex:</span>{formatHexSpaced(inspection.ivHex)}
                </div>
                <div className="font-mono text-cyan-300 break-all">
                  <span className="text-slate-500 mr-2">ASCII:</span>{hexToAscii(inspection.ivHex)}
                </div>
              </div>
            ) : (
              <div className="font-mono text-slate-500 italic">
                Mode ECB mengenkripsi setiap blok secara independen tanpa IV.
              </div>
            )}
          </div>

          {/* Subkunci DES dari Key Schedule */}
          {inspection.roundKeysHex && (
            <div className="rounded-lg bg-slate-950/80 border border-slate-800 p-3">
              <div className="flex items-center gap-1.5 text-slate-400 font-medium mb-2 flex-wrap">
                <KeyRound className="w-3.5 h-3.5 text-emerald-400" />
                <span>Subkunci DES (K1–K16 — PC-1 → Left Shift → PC-2, masing-masing 48-bit / 6 Byte)</span>
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-1.5">
                {inspection.roundKeysHex.map((rkHex, idx) => (
                  <div
                    key={idx}
                    className="flex items-center justify-between gap-2 px-2.5 py-1.5 rounded bg-slate-900 border border-slate-800/90 font-mono"
                  >
                    <span className="text-slate-400">K{idx + 1}:</span>
                    <span className="text-violet-300 text-[10px]">{formatHexSpaced(rkHex)}</span>
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* Pemecahan Blok Hex + ASCII */}
          <div className="space-y-2">
            <div className="flex items-center gap-1.5 text-slate-300 font-medium">
              <Binary className="w-3.5 h-3.5 text-cyan-400" />
              <span>Pemecahan Blok {isEncrypt ? 'Plaintext (Padded)' : 'Hasil Dekripsi'} &amp; Ciphertext (Hex + ASCII)</span>
            </div>
            <div className="max-h-72 overflow-y-auto space-y-1.5 pr-1">
              {cipherBlocks.map((cHex, idx) => {
                const pHex = sourceBlocks?.[idx] || '';
                return (
                  <div
                    key={idx}
                    className="rounded-lg bg-slate-950/90 border border-slate-800 p-2.5 flex flex-col gap-1.5 font-mono"
                  >
                    <div className="flex items-center justify-between">
                      <span className="text-[11px] font-semibold px-2 py-0.5 rounded bg-slate-800 text-cyan-300">
                        Blok {idx + 1}
                      </span>
                      <span className="text-[11px] text-slate-500">8 byte (64-bit)</span>
                    </div>
                    <div className="grid grid-cols-1 md:grid-cols-2 gap-2 text-[11px]">
                      <div className="space-y-1">
                        <span className="text-slate-500 block">
                          {isEncrypt ? 'Plaintext + Padding:' : 'Hasil Dekripsi Blok:'}
                        </span>
                        <div className="text-slate-200 break-all"><span className="text-slate-500">Hex: </span>{formatHexSpaced(pHex)}</div>
                        <div className="text-emerald-300 break-all"><span className="text-slate-500">ASCII: </span>{hexToAscii(pHex)}</div>
                      </div>
                      <div className="space-y-1">
                        <span className="text-slate-500 block">Ciphertext Blok:</span>
                        <div className="text-amber-300 break-all"><span className="text-slate-500">Hex: </span>{formatHexSpaced(cHex)}</div>
                        <div className="text-cyan-300 break-all whitespace-pre-wrap"><span className="text-slate-500">ASCII: </span>{hexToAscii(cHex)}</div>
                      </div>
                    </div>
                  </div>
                );
              })}
            </div>
            <p className="text-[11px] text-slate-500">Catatan: ASCII ditampilkan per byte (8-bit). Byte non-printable diganti “.” agar aman di UI; data asli tetap disimpan sebagai Hex.</p>
          </div>
        </div>
      )}
    </div>
  );
}
