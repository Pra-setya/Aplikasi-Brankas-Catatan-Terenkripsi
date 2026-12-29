import React, { useState, useEffect } from 'react';
import { ShieldCheck, Trash2, Cpu, AlertTriangle } from 'lucide-react';
import NoteForm from './components/NoteForm';
import VaultList from './components/VaultList';
import DecryptModal from './components/DecryptModal';

const STORAGE_KEY = 'brankas_catatan_block_cipher_v1';

function loadNotesFromStorage() {
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

export default function App() {
  const [notes, setNotes] = useState(loadNotesFromStorage);
  const [selectedNote, setSelectedNote] = useState(null);
  const [showResetConfirm, setShowResetConfirm] = useState(false);

  useEffect(() => {
    try {
      localStorage.setItem(STORAGE_KEY, JSON.stringify(notes));
    } catch {
      // Abaikan error penyimpanan jika kuota penuh
    }
  }, [notes]);

  const handleSaveNote = (newNote) => {
    setNotes((prev) => [newNote, ...prev]);
  };

  const handleDeleteNote = (id) => {
    setNotes((prev) => prev.filter((item) => item.id !== id));
    if (selectedNote?.id === id) {
      setSelectedNote(null);
    }
  };

  const handleResetAll = () => {
    setNotes([]);
    setSelectedNote(null);
    setShowResetConfirm(false);
    localStorage.removeItem(STORAGE_KEY);
  };

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100 flex flex-col">
      {/* Background Subtle Grid Accent */}
      <div className="pointer-events-none fixed inset-0 bg-[radial-gradient(ellipse_at_top,_var(--tw-gradient-stops))] from-emerald-950/25 via-slate-950 to-slate-950 -z-10" />

      {/* Header & Ringkasan Status */}
      <header className="border-b border-slate-800/80 bg-slate-900/70 backdrop-blur-md sticky top-0 z-30">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-4 flex flex-col md:flex-row md:items-center justify-between gap-4">
          <div className="flex items-start sm:items-center gap-3.5">
            <div className="p-2.5 rounded-xl bg-gradient-to-br from-emerald-500/20 to-cyan-500/20 border border-emerald-500/30 text-emerald-400 shrink-0">
              <ShieldCheck className="w-6 h-6" />
            </div>
            <div>
              <h1 className="text-lg sm:text-xl font-bold tracking-tight text-slate-100">
                Aplikasi Brankas Catatan Terenkripsi
              </h1>
              <div className="flex flex-wrap items-center gap-2 mt-0.5 text-xs text-slate-400">
                <span className="inline-flex items-center gap-1 text-emerald-300 font-medium">
                  <Cpu className="w-3.5 h-3.5" />
                  Custom SPN (4 Rounds) / DES (16 Rounds Feistel)
                </span>
                <span className="hidden sm:inline text-slate-600">•</span>
                <span>64-bit Block • PKCS#7 • CBC / ECB • Pure JavaScript</span>
              </div>
            </div>
          </div>

          {/* Ringkasan Status & Tombol Reset */}
          <div className="flex flex-wrap items-center gap-3">
            <div className="px-3.5 py-2 rounded-xl bg-slate-950/90 border border-slate-800 flex items-center gap-2.5">
              <span className="text-xs text-slate-400">Total Catatan:</span>
              <span className="text-sm font-bold font-mono text-cyan-300">
                {notes.length}
              </span>
            </div>

            <button
              type="button"
              onClick={() => setShowResetConfirm(true)}
              disabled={notes.length === 0}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-xl text-xs font-semibold border border-rose-500/30 bg-rose-500/10 text-rose-300 hover:bg-rose-500/20 disabled:opacity-40 disabled:cursor-not-allowed transition-colors cursor-pointer"
            >
              <Trash2 className="w-3.5 h-3.5" />
              <span>Reset Semua Data</span>
            </button>
          </div>
        </div>
      </header>

      {/* Main Content */}
      <main className="flex-1 max-w-7xl w-full mx-auto px-4 sm:px-6 lg:px-8 py-8">
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
          <div className="lg:col-span-5">
            <NoteForm onSaveNote={handleSaveNote} />
          </div>
          <div className="lg:col-span-7">
            <VaultList
              notes={notes}
              onOpenDecrypt={(note) => setSelectedNote(note)}
              onDeleteNote={handleDeleteNote}
            />
          </div>
        </div>
      </main>

      {/* Footer Info */}
      <footer className="border-t border-slate-800/70 py-4 text-center text-xs text-slate-500">
        Implementasi Block Cipher Edukatif: Custom SPN (4 Putaran: AddRoundKey → SubBytes → PermuteBytes) & DES (16 Putaran Feistel: IP → 16×Feistel → IP⁻¹) — tanpa library kriptografi eksternal.
      </footer>

      {/* Modal Dekripsi */}
      <DecryptModal
        note={selectedNote}
        onClose={() => setSelectedNote(null)}
      />

      {/* Modal Konfirmasi Reset Semua Data */}
      {showResetConfirm && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-950/80 backdrop-blur-sm"
          role="dialog"
          aria-modal="true"
          aria-labelledby="reset-confirm-title"
        >
          <div className="w-full max-w-md rounded-2xl border border-rose-500/40 bg-slate-900 p-6 shadow-2xl space-y-4">
            <div className="flex items-start gap-3">
              <div className="p-2.5 rounded-xl bg-rose-500/15 border border-rose-500/30 text-rose-400 shrink-0">
                <AlertTriangle className="w-5 h-5" />
              </div>
              <div>
                <h3 id="reset-confirm-title" className="text-base font-semibold text-slate-100">
                  Reset Semua Data Brankas?
                </h3>
                <p className="text-xs text-slate-400 mt-1 leading-relaxed">
                  Tindakan ini akan menghapus permanen seluruh{' '}
                  <strong className="text-slate-200">{notes.length} catatan terenkripsi</strong>{' '}
                  dari <code className="text-rose-300">localStorage</code>. Data yang dihapus tidak dapat dipulihkan.
                </p>
              </div>
            </div>

            <div className="flex items-center justify-end gap-2.5 pt-2">
              <button
                type="button"
                onClick={() => setShowResetConfirm(false)}
                className="px-4 py-2 rounded-xl bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs font-medium transition-colors cursor-pointer"
              >
                Batal
              </button>
              <button
                type="button"
                onClick={handleResetAll}
                className="px-4 py-2 rounded-xl bg-rose-600 hover:bg-rose-500 text-white text-xs font-semibold transition-colors cursor-pointer"
              >
                Ya, Hapus Semua
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
