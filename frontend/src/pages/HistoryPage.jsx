import { useCallback, useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  AlertCircle,
  ExternalLink,
  Filter,
  History,
  Loader2,
  ScanSearch,
  Search,
  Trash2,
} from 'lucide-react';
import RiskBadge from '../components/RiskBadge';
import ApiKeyGate from '../components/ApiKeyGate';
import {
  clearStoredApiKey,
  deleteHistoryRecord,
  extractApiError,
  fetchHistory,
  isAuthError,
} from '../services/api';

function formatDate(iso) {
  try {
    return new Date(iso).toLocaleString(undefined, {
      month: 'short',
      day: '2-digit',
      year: 'numeric',
      hour: '2-digit',
      minute: '2-digit',
    });
  } catch {
    return iso;
  }
}

export default function HistoryPage() {
  const [items, setItems] = useState([]);
  const [total, setTotal] = useState(0);
  const [search, setSearch] = useState('');
  const [riskFilter, setRiskFilter] = useState('ALL');
  const [sortBy, setSortBy] = useState('newest');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [needsAuth, setNeedsAuth] = useState(false);
  const [deletingId, setDeletingId] = useState(null);

  const loadHistory = useCallback(async () => {
    setLoading(true);
    setError('');
    setNeedsAuth(false);
    try {
      const data = await fetchHistory({
        search,
        riskLevel: riskFilter,
        sort: sortBy,
      });
      setItems(data.items || []);
      setTotal(data.total || 0);
    } catch (err) {
      if (isAuthError(err)) {
        setNeedsAuth(true);
      } else {
        setError(extractApiError(err));
      }
    } finally {
      setLoading(false);
    }
  }, [search, riskFilter, sortBy]);

  useEffect(() => {
    const timer = setTimeout(() => {
      loadHistory();
    }, 180);
    return () => clearTimeout(timer);
  }, [loadHistory]);

  const handleDelete = async (id) => {
    setDeletingId(id);
    setError('');
    try {
      await deleteHistoryRecord(id);
      setItems((prev) => prev.filter((item) => item.id !== id));
      setTotal((prev) => Math.max(0, prev - 1));
    } catch (err) {
      setError(extractApiError(err));
    } finally {
      setDeletingId(null);
    }
  };

  return (
    <div className="mx-auto max-w-7xl space-y-6 px-4 py-10 sm:px-6 lg:px-8">
      {/* Header */}
      <div className="flex flex-col justify-between gap-4 border-b border-slate-800/80 pb-6 sm:flex-row sm:items-end">
        <div>
          <div className="inline-flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wider text-blue-400">
            <History className="h-3.5 w-3.5" />
            SQLite Archive
          </div>
          <h1 className="mt-1.5 text-3xl font-bold text-white">Scan History</h1>
          <p className="mt-1 text-sm text-slate-400">
            Search, filter, inspect, and manage previously analyzed URL reports.
          </p>
        </div>
        <div className="flex items-center gap-2.5 self-start">
          {!needsAuth && (
            <button
              type="button"
              onClick={() => {
                clearStoredApiKey();
                setItems([]);
                setTotal(0);
                setNeedsAuth(true);
              }}
              className="btn-secondary text-xs"
            >
              Lock History
            </button>
          )}
          <Link to="/scanner" className="btn-primary text-xs">
            <ScanSearch className="h-3.5 w-3.5" />
            New URL Scan
          </Link>
        </div>
      </div>

      {needsAuth ? (
        <ApiKeyGate
          title="Unlock Scan History Archive"
          onAuthenticated={loadHistory}
        />
      ) : (
        <>

      {/* Controls */}
      <div className="soc-card p-4">
        <div className="grid gap-3 md:grid-cols-12">
          <div className="relative md:col-span-6">
            <Search className="pointer-events-none absolute left-3.5 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-500" />
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search by URL, hostname, or domain..."
              aria-label="Search scan history"
              className="soc-input pl-10"
            />
          </div>

          <div className="relative md:col-span-3">
            <Filter className="pointer-events-none absolute left-3.5 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-500" />
            <select
              value={riskFilter}
              onChange={(e) => setRiskFilter(e.target.value)}
              aria-label="Filter by risk category"
              className="soc-input pl-10"
            >
              <option value="ALL">All Risk Levels</option>
              <option value="LOW RISK">Low Risk (0–29)</option>
              <option value="MEDIUM RISK">Medium Risk (30–59)</option>
              <option value="HIGH RISK">High Risk (60–100)</option>
            </select>
          </div>

          <div className="md:col-span-3">
            <select
              value={sortBy}
              onChange={(e) => setSortBy(e.target.value)}
              aria-label="Sort scan history"
              className="soc-input"
            >
              <option value="newest">Newest First</option>
              <option value="oldest">Oldest First</option>
              <option value="highest_risk">Highest Risk Score</option>
              <option value="lowest_risk">Lowest Risk Score</option>
            </select>
          </div>
        </div>
      </div>

      {error && (
        <div className="flex items-center gap-2 rounded-lg border border-red-500/30 bg-red-500/10 p-4 text-sm text-red-300">
          <AlertCircle className="h-4 w-4 shrink-0" />
          <span>{error}</span>
        </div>
      )}

      {/* Results Table */}
      <div className="soc-card overflow-hidden">
        <div className="flex items-center justify-between border-b border-slate-800 px-5 py-3.5 text-xs text-slate-400">
          <span>
            Showing <strong className="text-slate-200">{items.length}</strong> of{' '}
            <strong className="text-slate-200">{total}</strong> matching record
            {total === 1 ? '' : 's'}
          </span>
        </div>

        {loading ? (
          <div className="flex flex-col items-center justify-center py-16">
            <Loader2 className="h-7 w-7 animate-spin text-blue-400" />
            <p className="mt-2.5 text-xs text-slate-400">Loading scan history...</p>
          </div>
        ) : items.length === 0 ? (
          <div className="px-6 py-16 text-center">
            <History className="mx-auto h-9 w-9 text-slate-600" />
            <h2 className="mt-3 text-base font-semibold text-slate-200">No Scan Records Found</h2>
            <p className="mt-1 text-xs text-slate-400">
              {search || riskFilter !== 'ALL'
                ? 'Try clearing your search query or changing the risk category filter.'
                : 'Analyze a URL in the scanner to store your first report.'}
            </p>
            <Link to="/scanner" className="btn-primary mt-4 inline-flex text-xs">
              Go to URL Scanner
            </Link>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead>
                <tr className="border-b border-slate-800 bg-navy-950/60 text-xs uppercase tracking-wider text-slate-400">
                  <th className="px-5 py-3.5 font-medium">Analyzed URL &amp; Hostname</th>
                  <th className="px-4 py-3.5 font-medium">Score</th>
                  <th className="px-4 py-3.5 font-medium">Risk Level</th>
                  <th className="px-4 py-3.5 font-medium">Scanned At</th>
                  <th className="px-5 py-3.5 text-right font-medium">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {items.map((record) => (
                  <tr key={record.id} className="transition-colors hover:bg-navy-800/40">
                    <td className="max-w-md px-5 py-4">
                      <p className="font-mono text-xs font-semibold text-slate-100">
                        {record.hostname}
                      </p>
                      <p
                        className="mt-0.5 truncate font-mono text-xs text-slate-400"
                        title={record.original_url}
                      >
                        {record.original_url}
                      </p>
                    </td>
                    <td className="px-4 py-4 font-mono text-sm font-bold text-slate-200">
                      {record.risk_score}/100
                    </td>
                    <td className="px-4 py-4">
                      <RiskBadge level={record.risk_level} />
                    </td>
                    <td className="whitespace-nowrap px-4 py-4 text-xs text-slate-400">
                      {formatDate(record.scanned_at)}
                    </td>
                    <td className="whitespace-nowrap px-5 py-4 text-right">
                      <div className="inline-flex items-center gap-2">
                        <Link
                          to={`/report/${record.id}`}
                          state={{ report: record }}
                          className="btn-secondary px-3 py-1.5 text-xs"
                        >
                          <ExternalLink className="h-3.5 w-3.5" />
                          Report
                        </Link>
                        <button
                          type="button"
                          onClick={() => handleDelete(record.id)}
                          disabled={deletingId === record.id}
                          aria-label={`Delete scan ${record.id}`}
                          className="inline-flex items-center justify-center rounded-lg border border-red-500/30 bg-red-500/10 p-2 text-red-400 transition-colors hover:bg-red-500/20 disabled:opacity-50"
                        >
                          {deletingId === record.id ? (
                            <Loader2 className="h-3.5 w-3.5 animate-spin" />
                          ) : (
                            <Trash2 className="h-3.5 w-3.5" />
                          )}
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
        </>
      )}
    </div>
  );
}
