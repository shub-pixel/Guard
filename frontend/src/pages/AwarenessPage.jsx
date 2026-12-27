import { useState } from 'react';
import { Link } from 'react-router-dom';
import { BookOpen, CheckCircle2, HelpCircle, Lightbulb, ScanSearch, Search } from 'lucide-react';
import { AWARENESS_TOPICS } from '../data/awarenessContent';

export default function AwarenessPage() {
  const [filter, setFilter] = useState('');

  const filteredTopics = AWARENESS_TOPICS.filter((topic) => {
    const q = filter.trim().toLowerCase();
    if (!q) return true;
    return (
      topic.title.toLowerCase().includes(q) ||
      topic.summary.toLowerCase().includes(q) ||
      topic.details.some((d) => d.toLowerCase().includes(q))
    );
  });

  return (
    <div className="mx-auto max-w-6xl space-y-8 px-4 py-10 sm:px-6 lg:px-8">
      {/* Header */}
      <div className="flex flex-col justify-between gap-4 border-b border-slate-800/80 pb-6 md:flex-row md:items-end">
        <div>
          <div className="inline-flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wider text-blue-400">
            <BookOpen className="h-3.5 w-3.5" />
            Educational Modules
          </div>
          <h1 className="mt-1.5 text-3xl font-bold text-white">
            Cybersecurity Awareness Center
          </h1>
          <p className="mt-1.5 max-w-2xl text-sm text-slate-400">
            Clear, practical lessons for students and everyday internet users on spotting phishing
            links, protecting passwords, and reporting attacks.
          </p>
        </div>

        <div className="flex flex-wrap gap-2.5">
          <Link to="/scanner" className="btn-secondary text-xs">
            <ScanSearch className="h-3.5 w-3.5" />
            Try URL Scanner
          </Link>
          <Link to="/quiz" className="btn-primary text-xs">
            <HelpCircle className="h-3.5 w-3.5" />
            Take Security Quiz
          </Link>
        </div>
      </div>

      {/* Topic Search */}
      <div className="relative max-w-md">
        <Search className="pointer-events-none absolute left-3.5 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-500" />
        <input
          type="text"
          value={filter}
          onChange={(e) => setFilter(e.target.value)}
          placeholder="Filter topics (e.g., HTTPS, MFA, QR code)..."
          aria-label="Filter awareness topics"
          className="soc-input pl-10"
        />
      </div>

      {/* Topics Grid */}
      <div className="grid gap-6 md:grid-cols-2">
        {filteredTopics.map((topic) => (
          <article key={topic.id} className="soc-card-hover flex flex-col justify-between p-6">
            <div>
              <div className="flex items-center justify-between gap-2">
                <span className="rounded-md border border-blue-500/30 bg-blue-500/10 px-2.5 py-0.5 font-mono text-xs font-semibold text-blue-400">
                  MODULE {topic.number}
                </span>
              </div>
              <h2 className="mt-3 text-xl font-bold text-white">{topic.title}</h2>
              <p className="mt-2 text-sm leading-relaxed text-slate-300">{topic.summary}</p>

              <ul className="mt-4 space-y-2">
                {topic.details.map((point, idx) => (
                  <li key={idx} className="flex items-start gap-2 text-xs leading-relaxed text-slate-400">
                    <CheckCircle2 className="mt-0.5 h-3.5 w-3.5 shrink-0 text-blue-400" />
                    <span>{point}</span>
                  </li>
                ))}
              </ul>
            </div>

            <div className="mt-5 rounded-lg border border-emerald-500/20 bg-emerald-500/5 p-3.5">
              <div className="flex items-center gap-1.5 text-xs font-semibold text-emerald-300">
                <Lightbulb className="h-3.5 w-3.5" />
                Key Takeaway
              </div>
              <p className="mt-1 text-xs leading-relaxed text-slate-300">{topic.tip}</p>
            </div>
          </article>
        ))}
      </div>

      {filteredTopics.length === 0 && (
        <div className="soc-card p-10 text-center text-sm text-slate-400">
          No awareness modules match "{filter}". Try another keyword.
        </div>
      )}
    </div>
  );
}
