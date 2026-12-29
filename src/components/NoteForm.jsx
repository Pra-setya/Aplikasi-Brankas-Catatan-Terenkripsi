import React, { useState } from 'react';
import { Lock, Eye, EyeOff, ShieldCheck, Sparkles, AlertCircle, Cpu } from 'lucide-react';
import { encryptText, ALGORITHMS } from '../utils/cryptoService';
import BlockInspector from './BlockInspector';

const CATEGORIES = [
  'Akun & Password',
  'Catatan Pribadi',
  'Keuangan',
  'Lainnya',
];

/**
 * Komponen NoteForm:
 * Form input untuk membuat catatan baru, memilih mode operasi (CBC/ECB),
 * memasukkan Secret Key, lalu mengenkripsi menggunakan Custom Block Cipher
 * sebelum disimpan ke brankas (localStorage).
 */
export default function NoteForm({ onSaveNote }) {
  const [title, setTitle] = useState('');
  const [category, setCategory] = useState('Akun & Password');
  const [content, setContent] = useState('');
  const [algorithm, setAlgorithm] = useState(ALGORITHMS.CUSTOM_SPN);
  const [mode, setMode] = useState('CBC');
  const [secretKey, setSecretKey] = useState('');
  const [showKey, setShowKey] = useState(false);
  const [error, setError] = useState('');
  const [lastInspection, setLastInspection] = useState(null);
  const [lastMode, setLastMode] = useState('CBC');
  const [lastAlgorithm, setLastAlgorithm] = useState(ALGORITHMS.CUSTOM_SPN);
  const [savedNotice, setSavedNotice] = useState('');

  const handleSubmit = (e) => {
    e.preventDefault();
    setError('');
    setSavedNotice('');

    if (!title.trim()) {
      setError('Judul catatan wajib diisi.');
      return;
    }
    if (!content) {
      setError('Isi catatan rahasia tidak boleh kosong.');
      return;
    }
    if (!secretKey) {
      setError('Kunci rahasia (Secret Key) wajib diisi untuk enkripsi.');
      return;
    }

    try {
      const encrypted = encryptText(content, secretKey, mode, algorithm);

      const newNote = {
        id: `note_${Date.now()}_${Math.random().toString(36).slice(2, 8)}`,
        title: title.trim(),
        category,
        algorithm: algorithm,
        mode: encrypted.mode,
        ivHex: encrypted.ivHex,
        ciphertextHex: encrypted.ciphertextHex,
        createdAt: new Date().toISOString(),
        blockCount: encrypted.inspection.numBlocks,
      };

      onSaveNote(newNote);
      setLastInspection(encrypted.inspection);
      setLastMode(encrypted.mode);
      setLastAlgorithm(algorithm);
      setSavedNotice(`Catatan "${newNote.title}" berhasil dienkripsi (${algorithm === ALGORITHMS.DES ? 'DES' : 'Custom SPN'} • ${encrypted.mode}) dan disimpan ke brankas.`);

      // Reset input rahasia setelah tersimpan agar tidak tertinggal di layar
      setTitle('');
      setContent('');
      setSecretKey('');
    } catch (err) {
      setError(err.message || 'Terjadi kesalahan saat mengenkripsi catatan.');
    }
  };

  return (
    <section className="rounded-2xl border border-slate-800 bg-slate-900/80 backdrop-blur-sm shadow-xl overflow-hidden">
      <div className="px-6 py-4 border-b border-slate-800 bg-slate-900/90 flex items-center justify-between">
        <div className="flex items-center gap-2.5">
          <div className="p-2 rounded-lg bg-emerald-500/15 border border-emerald-500/30 text-emerald-400">
            <Lock className="w-4 h-4" />
          </div>
          <div>
            <h2 className="text-base font-semibold text-slate-100">
              Tambah Catatan Rahasia
            </h2>
            <p className="text-xs text-slate-400">
              Isi catatan dienkripsi lokal per blok 8-byte sebelum masuk brankas
            </p>
          </div>
        </div>
      </div>

      <form onSubmit={handleSubmit} className="p-6 space-y-4">
        {error && (
          <div className="flex items-start gap-2.5 p-3 rounded-xl bg-rose-500/10 border border-rose-500/30 text-rose-300 text-sm">
            <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" />
            <span>{error}</span>
          </div>
        )}

        {savedNotice && (
          <div className="flex items-start gap-2.5 p-3 rounded-xl bg-emerald-500/10 border border-emerald-500/30 text-emerald-300 text-sm">
            <ShieldCheck className="w-4 h-4 shrink-0 mt-0.5" />
            <span>{savedNotice}</span>
          </div>
        )}

        {/* Judul & Kategori */}
        <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
          <div>
            <label htmlFor="note-title" className="block text-xs font-medium text-slate-300 mb-1.5">
              Judul Catatan <span className="text-slate-500">(Plaintext)</span>
            </label>
            <input
              id="note-title"
              type="text"
              value={title}
              onChange={(e) => setTitle(e.target.value)}
              placeholder="Contoh: PIN ATM Utama"
              className="w-full rounded-xl bg-slate-950 border border-slate-700/80 px-3.5 py-2.5 text-sm text-slate-100 placeholder:text-slate-500 focus:outline-none focus:border-emerald-500 focus:ring-1 focus:ring-emerald-500 transition-colors"
            />
          </div>

          <div>
            <label htmlFor="note-category" className="block text-xs font-medium text-slate-300 mb-1.5">
              Kategori
            </label>
            <select
              id="note-category"
              value={category}
              onChange={(e) => setCategory(e.target.value)}
              className="w-full rounded-xl bg-slate-950 border border-slate-700/80 px-3.5 py-2.5 text-sm text-slate-100 focus:outline-none focus:border-emerald-500 focus:ring-1 focus:ring-emerald-500 transition-colors"
            >
              {CATEGORIES.map((cat) => (
                <option key={cat} value={cat}>
                  {cat}
                </option>
              ))}
            </select>
          </div>
        </div>

        {/* Isi Catatan Rahasia */}
        <div>
          <label htmlFor="note-content" className="block text-xs font-medium text-slate-300 mb-1.5">
            Isi Catatan Rahasia <span className="text-slate-500">(Akan dienkripsi UTF-8 → PKCS#7 → Block Cipher)</span>
          </label>
          <textarea
            id="note-content"
            rows={4}
            value={content}
            onChange={(e) => setContent(e.target.value)}
            placeholder="Tulis data sensitif Anda di sini (mendukung spasi, angka, simbol, baris baru, dan UTF-8)..."
            className="w-full rounded-xl bg-slate-950 border border-slate-700/80 px-3.5 py-2.5 text-sm text-slate-100 placeholder:text-slate-500 focus:outline-none focus:border-emerald-500 focus:ring-1 focus:ring-emerald-500 transition-colors resize-y"
          />
        </div>

        {/* Algoritma Block Cipher */}
        <div>
          <span className="flex items-center gap-1.5 text-xs font-medium text-slate-300 mb-1.5">
            <Cpu className="w-3.5 h-3.5 text-cyan-400" />
            Algoritma Block Cipher
          </span>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
            {[
              {
                value: ALGORITHMS.CUSTOM_SPN,
                label: 'Custom SPN',
                sub: '4 Putaran (SPN)',
                activeClass: 'bg-sky-500/15 border-sky-500 text-sky-300 shadow-sm',
              },
              {
                value: ALGORITHMS.DES,
                label: 'DES',
                sub: '16 Putaran Feistel',
                activeClass: 'bg-violet-500/15 border-violet-500 text-violet-300 shadow-sm',
              },
            ].map((opt) => (
              <button
                key={opt.value}
                type="button"
                onClick={() => setAlgorithm(opt.value)}
                className={`px-3 py-2.5 rounded-xl border text-left transition-all cursor-pointer ${
                  algorithm === opt.value
                    ? opt.activeClass
                    : 'bg-slate-950 border-slate-700/80 text-slate-400 hover:border-slate-600'
                }`}
              >
                <div className="text-sm font-semibold">{opt.label}</div>
                <div className="text-[11px] opacity-80">{opt.sub}</div>
              </button>
            ))}
          </div>
        </div>

        {/* Mode Operasi & Kunci Rahasia */}
        <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
          <div>
            <span className="block text-xs font-medium text-slate-300 mb-1.5">
              Mode Operasi Block Cipher
            </span>
            <div className="grid grid-cols-2 gap-2">
              {['CBC', 'ECB'].map((m) => (
                <button
                  key={m}
                  type="button"
                  onClick={() => setMode(m)}
                  className={`px-3 py-2.5 rounded-xl border text-left transition-all cursor-pointer ${
                    mode === m
                      ? 'bg-emerald-500/15 border-emerald-500 text-emerald-300 shadow-sm'
                      : 'bg-slate-950 border-slate-700/80 text-slate-400 hover:border-slate-600'
                  }`}
                >
                  <div className="text-sm font-semibold font-mono">{m}</div>
                  <div className="text-[11px] opacity-80">
                    {m === 'CBC' ? 'Dengan IV acak 8B' : 'Independen per blok'}
                  </div>
                </button>
              ))}
            </div>
          </div>

          <div>
            <label htmlFor="note-secret-key" className="block text-xs font-medium text-slate-300 mb-1.5">
              Kunci Rahasia (Secret Key)
            </label>
            <div className="relative">
              <input
                id="note-secret-key"
                type={showKey ? 'text' : 'password'}
                value={secretKey}
                onChange={(e) => setSecretKey(e.target.value)}
                placeholder="Masukkan Secret Key..."
                className="w-full rounded-xl bg-slate-950 border border-slate-700/80 pl-3.5 pr-11 py-2.5 text-sm text-slate-100 placeholder:text-slate-500 focus:outline-none focus:border-emerald-500 focus:ring-1 focus:ring-emerald-500 transition-colors font-mono"
              />
              <button
                type="button"
                onClick={() => setShowKey((prev) => !prev)}
                aria-label={showKey ? 'Sembunyikan kunci' : 'Tampilkan kunci'}
                className="absolute right-2.5 top-1/2 -translate-y-1/2 p-1.5 rounded-lg text-slate-400 hover:text-slate-200 hover:bg-slate-800 transition-colors cursor-pointer"
              >
                {showKey ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
              </button>
            </div>
            <p className="mt-1.5 text-[11px] text-slate-500 leading-relaxed">
              {algorithm === ALGORITHMS.DES
                ? 'Kunci tidak pernah disimpan di brankas; hanya dipakai membentuk 16 subkunci (K1–K16) melalui PC-1, Left Shift, dan PC-2.'
                : 'Kunci tidak pernah disimpan di brankas; hanya dipakai membentuk 4 round key.'}
            </p>
          </div>
        </div>

        <button
          type="submit"
          className="w-full flex items-center justify-center gap-2 rounded-xl bg-emerald-600 hover:bg-emerald-500 active:bg-emerald-700 text-white font-semibold text-sm px-4 py-3 shadow-lg shadow-emerald-950/50 transition-all cursor-pointer"
        >
          <Sparkles className="w-4 h-4" />
          <span>Enkripsi &amp; Simpan ke Brankas</span>
        </button>

        {/* Panel Inspeksi Proses Blok Enkripsi Terakhir */}
        {lastInspection && (
          <div className="pt-2">
            <BlockInspector
              inspection={lastInspection}
              mode={lastMode}
              algorithm={lastAlgorithm}
              type="encrypt"
              defaultOpen={false}
              title="Lihat Detail Blok (Enkripsi Terakhir)"
            />
          </div>
        )}
      </form>
    </section>
  );
}
