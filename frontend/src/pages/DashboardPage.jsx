import { useCallback, useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  Activity,
  AlertCircle,
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  Database,
  Loader2,
  RefreshCw,
  ScanSearch,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import RiskBadge from '../components/RiskBadge';
import ApiKeyGate from '../components/ApiKeyGate';
import {
  clearStoredApiKey,
  extractApiError,
  fetchDashboardStats,
  isAuthError,
  scanUrl,
  validateUrlInput,
} from '../services/api';

function ChartTooltip({ active, payload, label }) {
  if (!active || !payload?.length) return null;
  return (
    <div className="rounded-lg border border-slate-700 bg-navy-950/95 px-3 py-2 text-xs shadow-lg">
      {label && <p className="mb-1 font-semibold text-slate-200">{label}</p>}
      {payload.map((entry) => (
        <div key={entry.name} className="flex items-center justify-between gap-4 text-slate-300">
          <span className="flex items-center gap-1.5">
            <span
              className="h-2 w-2 rounded-full"
              style={{ backgroundColor: entry.color || entry.payload?.color || '#3b82f6' }}
            />
            {entry.name}
          </span>
          <span className="font-mono font-semibold text-white">{entry.value}</span>
        </div>
      ))}
    </div>
  );
}

export default function DashboardPage() {
  const [stats, setStats] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [needsAuth, setNeedsAuth] = useState(false);

  const [quickUrl, setQuickUrl] = useState('');
  const [quickError, setQuickError] = useState('');
  const [quickLoading, setQuickLoading] = useState(false);
  const [latestScan, setLatestScan] = useState(null);

  const loadStats = useCallback(async () => {
    setLoading(true);
    setError('');
    setNeedsAuth(false);
    try {
      const data = await fetchDashboardStats();
      setStats(data);
    } catch (err) {
      if (isAuthError(err)) {
        setNeedsAuth(true);
      } else {
        setError(extractApiError(err));
      }
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadStats();
  }, [loadStats]);

  const handleQuickScan = async (e) => {
    e.preventDefault();
    setQuickError('');
    const check = validateUrlInput(quickUrl);
    if (!check.valid) {
      setQuickError(check.error);
      return;
    }

    setQuickLoading(true);
    try {
      const result = await scanUrl(check.normalizedUrl);
      setLatestScan(result);
      setQuickUrl('');
      await loadStats();
    } catch (err) {
      setQuickError(extractApiError(err));
    } finally {
      setQuickLoading(false);
    }
  };

  const hasData = (stats?.total_scans || 0) > 0;

  return (
    <div className="mx-auto max-w-7xl space-y-8 px-4 py-10 sm:px-6 lg:px-8">
      {/* Header */}
      <div className="flex flex-col justify-between gap-4 border-b border-slate-800/80 pb-6 sm:flex-row sm:items-end">
        <div>
          <div className="inline-flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wider text-blue-400">
            <Activity className="h-3.5 w-3.5" />
            Live SQLite Telemetry
          </div>
          <h1 className="mt-1.5 text-3xl font-bold text-white">Security Operations Dashboard</h1>
          <p className="mt-1 text-sm text-slate-400">
            All metrics, charts, and scan summaries below are computed directly from persisted
            database records.
          </p>
        </div>

        <div className="flex items-center gap-2.5">
          {!needsAuth && (
            <button
              type="button"
              onClick={() => {
                clearStoredApiKey();
                setStats(null);
                setNeedsAuth(true);
              }}
              className="btn-secondary text-xs"
            >
              Lock Access
            </button>
          )}
          <button type="button" onClick={loadStats} disabled={loading} className="btn-secondary text-xs">
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
            Refresh
          </button>
          <Link to="/scanner" className="btn-primary text-xs">
            <ScanSearch className="h-3.5 w-3.5" />
            Full Scanner
          </Link>
        </div>
      </div>

      {needsAuth ? (
        <ApiKeyGate
          title="Unlock Security Operations Dashboard"
          onAuthenticated={loadStats}
        />
      ) : (
        <>

      {error && (
        <div className="soc-card border-red-500/30 bg-red-500/10 p-4 text-sm text-red-300">
          <div className="flex items-center gap-2">
            <AlertCircle className="h-4 w-4 shrink-0" />
            <span>{error}</span>
          </div>
        </div>
      )}

      {/* KPI Metric Cards */}
      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <div className="soc-card p-5">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium uppercase tracking-wider text-slate-400">
              Total URLs Scanned
            </span>
            <Database className="h-4 w-4 text-blue-400" />
          </div>
          <p className="mt-3 font-mono text-3xl font-bold text-white">
            {loading ? '—' : stats?.total_scans ?? 0}
          </p>
          <p className="mt-1 text-xs text-slate-400">
            Avg Score: <span className="font-mono text-slate-200">{stats?.average_risk_score ?? 0}/100</span>
          </p>
        </div>

        <div className="soc-card p-5">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium uppercase tracking-wider text-slate-400">
              Safe URLs (Low Risk)
            </span>
            <ShieldCheck className="h-4 w-4 text-emerald-400" />
          </div>
          <p className="mt-3 font-mono text-3xl font-bold text-emerald-400">
            {loading ? '—' : stats?.low_risk_count ?? 0}
          </p>
          <p className="mt-1 text-xs text-slate-400">Score 0–29</p>
        </div>

        <div className="soc-card p-5">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium uppercase tracking-wider text-slate-400">
              Suspicious (Medium Risk)
            </span>
            <AlertTriangle className="h-4 w-4 text-amber-400" />
          </div>
          <p className="mt-3 font-mono text-3xl font-bold text-amber-400">
            {loading ? '—' : stats?.medium_risk_count ?? 0}
          </p>
          <p className="mt-1 text-xs text-slate-400">Score 30–59</p>
        </div>

        <div className="soc-card p-5">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium uppercase tracking-wider text-slate-400">
              High-Risk URLs
            </span>
            <ShieldAlert className="h-4 w-4 text-red-400" />
          </div>
          <p className="mt-3 font-mono text-3xl font-bold text-red-400">
            {loading ? '—' : stats?.high_risk_count ?? 0}
          </p>
          <p className="mt-1 text-xs text-slate-400">Score 60–100</p>
        </div>
      </div>

      {/* Quick URL Scanner */}
      <div className="soc-card p-6">
        <div className="flex flex-col justify-between gap-2 sm:flex-row sm:items-center">
          <div>
            <h2 className="text-base font-semibold text-white">Quick URL Scanner</h2>
            <p className="text-xs text-slate-400">
              Run a static scan directly from the dashboard and update live analytics.
            </p>
          </div>
          {latestScan && (
            <Link
              to={`/report/${latestScan.id}`}
              state={{ report: latestScan }}
              className="inline-flex items-center gap-1.5 text-xs font-medium text-blue-400 hover:text-blue-300"
            >
              Open Last Report #{latestScan.id}
              <ArrowRight className="h-3.5 w-3.5" />
            </Link>
          )}
        </div>

        <form onSubmit={handleQuickScan} className="mt-4 flex flex-col gap-3 sm:flex-row">
          <input
            type="text"
            value={quickUrl}
            onChange={(e) => {
              setQuickUrl(e.target.value);
              if (quickError) setQuickError('');
            }}
            placeholder="https://example.com or http://login.verify.example.test"
            aria-label="Quick scan URL"
            className="soc-input flex-1 font-mono"
          />
          <button type="submit" disabled={quickLoading} className="btn-primary shrink-0">
            {quickLoading ? (
              <>
                <Loader2 className="h-4 w-4 animate-spin" />
                Scanning...
              </>
            ) : (
              <>
                <ScanSearch className="h-4 w-4" />
                Quick Scan
              </>
            )}
          </button>
        </form>

        {quickError && (
          <p className="mt-2.5 flex items-center gap-1.5 text-xs text-red-400">
            <AlertCircle className="h-3.5 w-3.5" />
            {quickError}
          </p>
        )}

        {latestScan && (
          <div className="mt-4 flex flex-wrap items-center justify-between gap-3 rounded-lg border border-slate-800 bg-navy-950/80 px-4 py-3">
            <div className="min-w-0 flex-1">
              <p className="truncate font-mono text-xs text-slate-200">{latestScan.original_url}</p>
              <p className="mt-0.5 text-[11px] text-slate-400">
                Score: <span className="font-mono text-slate-200">{latestScan.risk_score}/100</span>{' '}
                • Host: <span className="font-mono">{latestScan.hostname}</span>
              </p>
            </div>
            <div className="flex items-center gap-3">
              <RiskBadge level={latestScan.risk_level} />
              <Link
                to={`/report/${latestScan.id}`}
                state={{ report: latestScan }}
                className="btn-secondary px-3 py-1.5 text-xs"
              >
                View Report
              </Link>
            </div>
          </div>
        )}
      </div>

      {/* Charts Row */}
      <div className="grid gap-6 lg:grid-cols-3">
        {/* Risk Distribution Chart */}
        <div className="soc-card p-6">
          <h2 className="text-base font-semibold text-white">Risk Distribution</h2>
          <p className="mt-0.5 text-xs text-slate-400">Breakdown by heuristic risk tier</p>

          {loading && !stats ? (
            <div className="flex h-64 flex-col items-center justify-center text-center">
              <Loader2 className="h-7 w-7 animate-spin text-blue-400" />
              <p className="mt-2 text-xs text-slate-400">Loading risk distribution...</p>
            </div>
          ) : !hasData ? (
            <div className="flex h-64 flex-col items-center justify-center text-center">
              <ShieldCheck className="h-8 w-8 text-slate-600" />
              <p className="mt-2 text-sm font-medium text-slate-300">No scans recorded yet</p>
              <p className="mt-1 text-xs text-slate-500">
                Scan a URL above to populate risk distribution.
              </p>
            </div>
          ) : (
            <>
              <div className="mt-4 h-56 w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <PieChart>
                    <Pie
                      data={stats.risk_distribution.filter((d) => d.count > 0)}
                      dataKey="count"
                      nameKey="name"
                      cx="50%"
                      cy="50%"
                      innerRadius={52}
                      outerRadius={80}
                      paddingAngle={3}
                    >
                      {stats.risk_distribution
                        .filter((d) => d.count > 0)
                        .map((entry) => (
                          <Cell key={entry.name} fill={entry.color} />
                        ))}
                    </Pie>
                    <Tooltip content={<ChartTooltip />} />
                  </PieChart>
                </ResponsiveContainer>
              </div>
              <div className="mt-2 space-y-1.5">
                {stats.risk_distribution.map((item) => (
                  <div key={item.name} className="flex items-center justify-between text-xs">
                    <span className="flex items-center gap-2 text-slate-300">
                      <span
                        className="h-2.5 w-2.5 rounded-full"
                        style={{ backgroundColor: item.color }}
                      />
                      {item.name}
                    </span>
                    <span className="font-mono font-semibold text-white">{item.count}</span>
                  </div>
                ))}
              </div>
            </>
          )}
        </div>

        {/* Daily Activity Chart */}
        <div className="soc-card p-6 lg:col-span-2">
          <h2 className="text-base font-semibold text-white">Daily Scanning Activity</h2>
          <p className="mt-0.5 text-xs text-slate-400">
            Last 7 days (UTC) grouped by risk classification
          </p>

          {loading && !stats ? (
            <div className="flex h-64 flex-col items-center justify-center text-center">
              <Loader2 className="h-7 w-7 animate-spin text-blue-400" />
              <p className="mt-2 text-xs text-slate-400">Loading daily activity...</p>
            </div>
          ) : !hasData ? (
            <div className="flex h-64 flex-col items-center justify-center text-center">
              <Activity className="h-8 w-8 text-slate-600" />
              <p className="mt-2 text-sm font-medium text-slate-300">No daily activity yet</p>
              <p className="mt-1 text-xs text-slate-500">
                Daily scan counts will appear here as URLs are analyzed.
              </p>
            </div>
          ) : (
            <div className="mt-4 h-64 w-full">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={stats.daily_activity}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" vertical={false} />
                  <XAxis dataKey="label" stroke="#64748b" fontSize={12} tickLine={false} />
                  <YAxis
                    stroke="#64748b"
                    fontSize={12}
                    tickLine={false}
                    allowDecimals={false}
                  />
                  <Tooltip content={<ChartTooltip />} />
                  <Bar dataKey="low_risk" name="Low Risk" stackId="a" fill="#22c55e" radius={[0, 0, 0, 0]} />
                  <Bar dataKey="medium_risk" name="Medium Risk" stackId="a" fill="#f59e0b" />
                  <Bar dataKey="high_risk" name="High Risk" stackId="a" fill="#ef4444" radius={[4, 4, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          )}
        </div>
      </div>

      {/* Bottom Row: Recent Scans & Security Recommendations */}
      <div className="grid gap-6 lg:grid-cols-3">
        <div className="soc-card p-6 lg:col-span-2">
          <div className="mb-4 flex items-center justify-between">
            <div>
              <h2 className="text-base font-semibold text-white">Recent Scan History</h2>
              <p className="text-xs text-slate-400">Latest URLs stored in SQLite</p>
            </div>
            <Link to="/history" className="text-xs font-medium text-blue-400 hover:text-blue-300">
              View All History →
            </Link>
          </div>

          {loading && !stats ? (
            <div className="flex flex-col items-center justify-center py-10 text-center">
              <Loader2 className="h-7 w-7 animate-spin text-blue-400" />
              <p className="mt-2 text-xs text-slate-400">Loading recent scans...</p>
            </div>
          ) : !hasData ? (
            <div className="rounded-lg border border-dashed border-slate-800 py-10 text-center">
              <p className="text-sm text-slate-300">Your scan history is currently empty.</p>
              <Link to="/scanner" className="btn-primary mt-3 inline-flex text-xs">
                Run Your First Scan
              </Link>
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-slate-800 text-slate-400">
                    <th className="pb-3 font-medium">Domain / URL</th>
                    <th className="pb-3 font-medium">Score</th>
                    <th className="pb-3 font-medium">Classification</th>
                    <th className="pb-3 text-right font-medium">Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {stats.recent_scans.map((scan) => (
                    <tr key={scan.id} className="hover:bg-navy-800/40">
                      <td className="max-w-xs py-3 pr-4">
                        <p className="font-mono font-medium text-slate-200">{scan.hostname}</p>
                        <p className="truncate font-mono text-[11px] text-slate-500">
                          {scan.original_url}
                        </p>
                      </td>
                      <td className="py-3 pr-4 font-mono font-semibold text-slate-200">
                        {scan.risk_score}/100
                      </td>
                      <td className="py-3 pr-4">
                        <RiskBadge level={scan.risk_level} />
                      </td>
                      <td className="py-3 text-right">
                        <Link
                          to={`/report/${scan.id}`}
                          state={{ report: scan }}
                          className="text-blue-400 hover:text-blue-300"
                        >
                          Open Report
                        </Link>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>

        {/* Security Recommendations */}
        <div className="soc-card p-6">
          <h2 className="text-base font-semibold text-white">Security Recommendations</h2>
          <p className="mt-0.5 text-xs text-slate-400">
            Guidance based on detected scan patterns
          </p>

          {stats?.top_indicators?.length ? (
            <div className="mt-4 space-y-2.5">
              <p className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                Most Observed Indicators
              </p>
              {stats.top_indicators.map((item) => (
                <div
                  key={item.id}
                  className="flex items-center justify-between gap-2 rounded-lg border border-slate-800 bg-navy-950/70 px-3 py-2 text-xs"
                >
                  <span className="truncate text-slate-200">{item.title}</span>
                  <span className="shrink-0 rounded bg-blue-500/15 px-2 py-0.5 font-mono text-[11px] text-blue-300">
                    {item.count}×
                  </span>
                </div>
              ))}
            </div>
          ) : null}

          <div className="mt-4 space-y-2.5">
            {[
              'Always verify the base domain right before the first single "/".',
              'Never treat HTTPS alone as proof that a website is trustworthy.',
              'Use a password manager and phishing-resistant MFA on critical accounts.',
            ].map((tip) => (
              <div
                key={tip}
                className="flex items-start gap-2 rounded-lg border border-slate-800/80 bg-navy-950/50 p-3 text-xs text-slate-300"
              >
                <CheckCircle2 className="mt-0.5 h-3.5 w-3.5 shrink-0 text-emerald-400" />
                <span>{tip}</span>
              </div>
            ))}
          </div>
        </div>
      </div>
        </>
      )}
    </div>
  );
}
