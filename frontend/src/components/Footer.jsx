import { Link } from 'react-router-dom';
import { Lock, Shield } from 'lucide-react';

export default function Footer() {
  return (
    <footer className="no-print border-t border-slate-800/80 bg-navy-950">
      <div className="mx-auto max-w-7xl px-4 py-10 sm:px-6 lg:px-8">
        <div className="grid gap-8 md:grid-cols-3">
          <div>
            <div className="flex items-center gap-2.5">
              <div className="flex h-8 w-8 items-center justify-center rounded-lg border border-blue-500/40 bg-blue-500/15 text-blue-400">
                <Shield className="h-4 w-4" />
              </div>
              <span className="text-base font-bold text-white">PhishGuard</span>
            </div>
            <p className="mt-3 max-w-sm text-sm leading-relaxed text-slate-400">
              An educational cybersecurity platform and static URL inspection tool built to help
              internet users recognize phishing heuristics before clicking unfamiliar links.
            </p>
          </div>

          <div>
            <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-300">
              Platform Modules
            </h3>
            <ul className="mt-3 space-y-2 text-sm text-slate-400">
              <li>
                <Link to="/scanner" className="hover:text-blue-400">
                  URL Scanner
                </Link>
              </li>
              <li>
                <Link to="/dashboard" className="hover:text-blue-400">
                  Security Operations Dashboard
                </Link>
              </li>
              <li>
                <Link to="/history" className="hover:text-blue-400">
                  Scan History Archive
                </Link>
              </li>
              <li>
                <Link to="/awareness" className="hover:text-blue-400">
                  Cybersecurity Awareness Center
                </Link>
              </li>
              <li>
                <Link to="/quiz" className="hover:text-blue-400">
                  Interactive Phishing Quiz
                </Link>
              </li>
            </ul>
          </div>

          <div>
            <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-300">
              Safety Architecture
            </h3>
            <div className="mt-3 rounded-lg border border-slate-800 bg-navy-900/70 p-3.5 text-xs leading-relaxed text-slate-400">
              <div className="mb-1.5 flex items-center gap-1.5 font-semibold text-slate-200">
                <Lock className="h-3.5 w-3.5 text-blue-400" />
                Zero-Fetch Static Inspection
              </div>
              Submitted URLs are never visited, crawled, resolved via DNS, or executed by
              PhishGuard. All scores reflect structural string heuristics only.
            </div>
          </div>
        </div>

        <div className="mt-8 flex flex-col items-start justify-between gap-3 border-t border-slate-800/80 pt-6 text-xs text-slate-500 sm:flex-row sm:items-center">
          <p>PhishGuard — Intelligent Phishing URL Detection &amp; Cybersecurity Awareness Platform</p>
          <p>FastAPI + SQLite + React + Tailwind CSS</p>
        </div>
      </div>
    </footer>
  );
}
