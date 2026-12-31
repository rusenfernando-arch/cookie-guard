import { useState } from 'react';
import { Check, Copy, Download, FileCode2, Image as ImageIcon } from 'lucide-react';
import {
  ALL_EXTENSION_FILES,
  triggerDownload,
  type ExtensionFileEntry,
} from '../lib/extensionBundle';

export function SourceFilesView() {
  const [selectedPath, setSelectedPath] = useState<string>('manifest.json');
  const [copiedPath, setCopiedPath] = useState<string | null>(null);

  const selectedFile: ExtensionFileEntry =
    ALL_EXTENSION_FILES.find((f) => f.path === selectedPath) ?? ALL_EXTENSION_FILES[0];

  const handleCopy = async () => {
    if (!selectedFile.content) return;
    await navigator.clipboard.writeText(selectedFile.content);
    setCopiedPath(selectedFile.path);
    setTimeout(() => setCopiedPath(null), 1600);
  };

  const handleDownloadSingle = async () => {
    if (selectedFile.kind === 'text' && selectedFile.content !== undefined) {
      const blob = new Blob([selectedFile.content], { type: 'text/plain;charset=utf-8' });
      triggerDownload(blob, selectedFile.path.split('/').pop() || selectedFile.path);
      return;
    }
    if (selectedFile.kind === 'image' && selectedFile.iconUrl) {
      const response = await fetch(selectedFile.iconUrl);
      const blob = await response.blob();
      triggerDownload(blob, selectedFile.path.split('/').pop() || selectedFile.path);
    }
  };

  return (
    <div className="space-y-6">
      <div className="border-b border-slate-200 pb-6">
        <h1 className="text-2xl font-bold tracking-tight text-slate-900 sm:text-3xl">
          Extension source files
        </h1>
        <p className="mt-2 max-w-2xl text-sm leading-relaxed text-slate-600 sm:text-base">
          Browse every deliverable bundled into <code className="font-mono text-xs text-slate-800">cookie-guard-mv3.zip</code>.
          Use the Download ZIP button in the header to export all 8 files ready for Chrome or Edge Load unpacked.
        </p>
      </div>

      <div className="grid overflow-hidden rounded-lg border border-slate-200 bg-white lg:grid-cols-[280px_1fr]">
        {/* File List Sidebar */}
        <aside className="border-b border-slate-200 bg-slate-50 lg:border-b-0 lg:border-r">
          <div className="border-b border-slate-200 px-4 py-3 text-xs font-bold text-slate-700">
            Deliverables ({ALL_EXTENSION_FILES.length})
          </div>
          <ul className="divide-y divide-slate-200/70">
            {ALL_EXTENSION_FILES.map((file) => {
              const active = file.path === selectedFile.path;
              return (
                <li key={file.path}>
                  <button
                    type="button"
                    onClick={() => setSelectedPath(file.path)}
                    className={`flex w-full items-center justify-between gap-2 px-4 py-3 text-left transition-colors ${
                      active
                        ? 'bg-white text-teal-800'
                        : 'text-slate-700 hover:bg-slate-100 hover:text-slate-900'
                    }`}
                  >
                    <span className="flex min-w-0 items-center gap-2">
                      {file.kind === 'image' ? (
                        <ImageIcon className="h-4 w-4 shrink-0 text-slate-400" aria-hidden="true" />
                      ) : (
                        <FileCode2 className="h-4 w-4 shrink-0 text-slate-400" aria-hidden="true" />
                      )}
                      <span className="truncate font-mono text-xs font-medium">{file.label}</span>
                    </span>
                    <span className="shrink-0 font-mono text-[11px] text-slate-500 tabular-nums">
                      {file.bytes >= 1024 ? `${(file.bytes / 1024).toFixed(1)} KB` : `${file.bytes} B`}
                    </span>
                  </button>
                </li>
              );
            })}
          </ul>
        </aside>

        {/* File Viewer Pane */}
        <div className="flex min-w-0 flex-col">
          <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 px-5 py-3.5">
            <div className="min-w-0">
              <div className="font-mono text-sm font-semibold text-slate-900">{selectedFile.path}</div>
              <div className="mt-0.5 text-xs text-slate-500">{selectedFile.description}</div>
            </div>
            <div className="flex shrink-0 items-center gap-2">
              {selectedFile.kind === 'text' && (
                <button
                  type="button"
                  onClick={handleCopy}
                  className="inline-flex items-center gap-1.5 whitespace-nowrap rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 transition-colors hover:bg-slate-50"
                >
                  {copiedPath === selectedFile.path ? (
                    <>
                      <Check className="h-3.5 w-3.5 text-emerald-700" aria-hidden="true" />
                      <span>Copied</span>
                    </>
                  ) : (
                    <>
                      <Copy className="h-3.5 w-3.5" aria-hidden="true" />
                      <span>Copy</span>
                    </>
                  )}
                </button>
              )}
              <button
                type="button"
                onClick={handleDownloadSingle}
                className="inline-flex items-center gap-1.5 whitespace-nowrap rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 transition-colors hover:bg-slate-50"
              >
                <Download className="h-3.5 w-3.5" aria-hidden="true" />
                <span>Download file</span>
              </button>
            </div>
          </div>

          {selectedFile.kind === 'image' && selectedFile.iconUrl ? (
            <div className="flex flex-1 flex-col items-center justify-center gap-8 p-10">
              <div className="grid w-full max-w-md grid-cols-2 gap-4">
                <div className="flex flex-col items-center justify-center gap-3 rounded-lg border border-slate-200 bg-slate-50 p-8">
                  <img
                    src={selectedFile.iconUrl}
                    alt={`${selectedFile.label} preview on light background`}
                    className="h-24 w-24 object-contain"
                    style={{ imageRendering: selectedFile.path.includes('16') ? 'pixelated' : 'auto' }}
                    referrerPolicy="no-referrer"
                  />
                  <span className="text-xs text-slate-500">Light toolbar</span>
                </div>
                <div className="flex flex-col items-center justify-center gap-3 rounded-lg border border-slate-800 bg-slate-900 p-8">
                  <img
                    src={selectedFile.iconUrl}
                    alt={`${selectedFile.label} preview on dark background`}
                    className="h-24 w-24 object-contain"
                    style={{ imageRendering: selectedFile.path.includes('16') ? 'pixelated' : 'auto' }}
                    referrerPolicy="no-referrer"
                  />
                  <span className="text-xs text-slate-400">Dark toolbar</span>
                </div>
              </div>
              <div className="text-xs text-slate-500 tabular-nums">
                {selectedFile.path} · {selectedFile.bytes} bytes · PNG RGBA
              </div>
            </div>
          ) : (
            <pre className="max-h-[620px] overflow-auto bg-slate-950 p-5 font-mono text-xs leading-relaxed text-slate-100">
              <code>{selectedFile.content}</code>
            </pre>
          )}
        </div>
      </div>
    </div>
  );
}
