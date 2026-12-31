import { Download } from 'lucide-react';

export type ViewId = 'simulator' | 'lab' | 'files' | 'install';

interface TopBarProps {
  activeView: ViewId;
  onSelectView: (view: ViewId) => void;
  onDownloadZip: () => void;
  isZipping: boolean;
}

const NAV_ITEMS: Array<{ id: ViewId; label: string; shortLabel: string }> = [
  { id: 'simulator', label: 'Popup Simulator', shortLabel: 'Simulator' },
  { id: 'lab', label: 'Detection Lab', shortLabel: 'Lab' },
  { id: 'files', label: 'Source Files', shortLabel: 'Files' },
  { id: 'install', label: 'Install & Limits', shortLabel: 'Install' },
];

export function TopBar({ activeView, onSelectView, onDownloadZip, isZipping }: TopBarProps) {
  return (
    <header className="sticky top-0 z-20 border-b border-slate-200 bg-white">
      <div className="mx-auto flex max-w-7xl items-center justify-between gap-4 px-4 py-3 sm:gap-8 sm:px-6 lg:px-8">
        <button
          type="button"
          onClick={() => onSelectView('simulator')}
          className="font-display shrink-0 whitespace-nowrap text-lg font-bold tracking-tight text-slate-900"
        >
          Cookie Guard
        </button>

        <nav aria-label="Primary navigation" className="hidden items-center gap-6 md:flex">
          {NAV_ITEMS.map((item) => {
            const active = activeView === item.id;
            return (
              <button
                key={item.id}
                type="button"
                aria-current={active ? 'page' : undefined}
                onClick={() => onSelectView(item.id)}
                className={`shrink-0 whitespace-nowrap border-b-2 py-1 text-sm font-medium transition-colors duration-150 ${
                  active
                    ? 'border-teal-700 text-slate-900'
                    : 'border-transparent text-slate-600 hover:border-slate-300 hover:text-slate-900'
                }`}
              >
                {item.label}
              </button>
            );
          })}
        </nav>

        <div className="shrink-0">
          <button
            type="button"
            onClick={onDownloadZip}
            disabled={isZipping}
            className="inline-flex shrink-0 items-center gap-2 whitespace-nowrap rounded-md bg-teal-700 px-3.5 py-2 text-sm font-medium text-white transition-colors duration-150 hover:bg-teal-800 disabled:opacity-60 sm:px-4"
          >
            <Download className="h-4 w-4 shrink-0" aria-hidden="true" />
            <span>{isZipping ? 'Packaging...' : 'Download ZIP'}</span>
          </button>
        </div>
      </div>

      {/* Compact single-row mobile navigation (all 4 tabs fit at 390px without clipping) */}
      <nav
        aria-label="Mobile navigation"
        className="grid grid-cols-4 gap-1 border-t border-slate-100 px-3 py-1.5 md:hidden"
      >
        {NAV_ITEMS.map((item) => {
          const active = activeView === item.id;
          return (
            <button
              key={item.id}
              type="button"
              aria-current={active ? 'page' : undefined}
              onClick={() => onSelectView(item.id)}
              className={`whitespace-nowrap rounded-md px-2 py-1.5 text-center text-xs font-medium transition-colors duration-150 ${
                active ? 'bg-slate-900 text-white' : 'text-slate-600 hover:bg-slate-100 hover:text-slate-900'
              }`}
            >
              {item.shortLabel}
            </button>
          );
        })}
      </nav>
    </header>
  );
}
