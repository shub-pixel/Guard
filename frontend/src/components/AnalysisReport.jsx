import { useState } from 'react';
import {
  AlertCircle,
  Check,
  CheckCircle2,
  Clock,
  Copy,
  ExternalLink,
  Globe,
  IndianRupee,
  Info,
  Loader2,
  Lock,
  Printer,
  ShieldAlert,
  Unlock,
} from 'lucide-react';
import RiskBadge, { getRiskTheme } from './RiskBadge';
import { extractApiError, lookupVirusTotal } from '../services/api';

function formatTimestamp(isoString) {
  if (!isoString) return 'Unknown';
  try {
    return new Date(isoString).toLocaleString(undefined, {
      year: 'numeric',
      month: 'short',
      day: '2-digit',
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
    });
  } catch {
    return isoString;
  }
}

export default function AnalysisReport({ report }) {
  const [copied, setCopied] = useState(false);
  const [vtPromptOpen, setVtPromptOpen] = useState(false);
  const [vtLoading, setVtLoading] = useState(false);
  const [vtResult, setVtResult] = useState(null);
  const [vtError, setVtError] = useState('');

  if (!report) return null;

  const theme = getRiskTheme(report.risk_level);
  const isHttpUrl =
    typeof report.original_url === 'string' &&
    /^https?:\/\//i.test(report.original_url);

  const handleVirusTotalLookup = async () => {
    setVtLoading(true);
    setVtError('');
    try {
      const res = await lookupVirusTotal(report.original_url, true);
      setVtResult(res);
      setVtPromptOpen(false);
    } catch (err) {
      setVtError(extractApiError(err));
    } finally {
      setVtLoading(false);
    }
  };

  const handleCopyReport = async () => {
    const lines = [
      '=== PhishGuard Security Analysis Report ===',
      `URL: ${report.original_url}`,
      `Hostname: ${report.hostname}`,
      `Domain: ${report.domain}`,
      `Risk Score: ${report.risk_score}/100`,
      `Classification: ${report.risk_level}`,
      `HTTPS: ${report.is_https ? 'Yes' : 'No (HTTP)'}`,
      `URL Length: ${report.url_length} characters`,
      `Subdomains: ${report.subdomain_count}`,
      `IP-Based Hostname: ${report.is_ip_address ? 'Yes' : 'No'}`,
      `URL Shortener: ${report.is_shortener ? 'Yes' : 'No'}`,
      `Scanned At: ${formatTimestamp(report.scanned_at)}`,
      '',
      'Detected Indicators:',
      ...(report.detected_indicators?.length
        ? report.detected_indicators.map(
            (ind) => `- [${ind.severity.toUpperCase()} +${ind.weight}] ${ind.title}: ${ind.description}`
          )
        : ['- None detected']),
      '',
      'Positive Indicators:',
      ...(report.positive_indicators?.length
        ? report.positive_indicators.map((pos) => `- ${pos.title}`)
        : ['- None recorded']),
      '',
      'Recommendations:',
      ...(report.recommendations || []).map((rec) => `- ${rec}`),
      '',
      `Disclaimer: ${report.disclaimer}`,
    ];

    try {
      await navigator.clipboard.writeText(lines.join('\n'));
      setCopied(true);
      setTimeout(() => setCopied(false), 2500);
    } catch {
      setCopied(false);
    }
  };

  const handlePrint = () => {
    window.print();
  };

  return (
    <div className="space-y-6">
      {/* Top Summary Card */}
      <div className={`soc-card print-surface border ${theme.border} p-6`}>
        <div className="flex flex-col justify-between gap-6 lg:flex-row lg:items-center">
          <div className="min-w-0 flex-1 space-y-3">
            <div className="flex flex-wrap items-center gap-3">
              <RiskBadge
                level={report.risk_level}
                label={report.risk_level_label}
                size="lg"
              />
              <span className="inline-flex items-center gap-1.5 text-xs text-slate-400">
                <Clock className="h-3.5 w-3.5" />
                Scanned {formatTimestamp(report.scanned_at)}
              </span>
              {report.id && (
                <span className="rounded bg-navy-800 px-2 py-0.5 font-mono text-xs text-slate-400">
                  Report #{report.id}
                </span>
              )}
            </div>

            <div>
              <p className="text-xs font-medium uppercase tracking-wider text-slate-400">
                Analyzed URL (Static Text — Never Visited)
              </p>
              <p className="print-text-dark mt-1 break-all rounded-lg border border-slate-800 bg-navy-950/80 px-3.5 py-2.5 font-mono text-sm text-slate-200">
                {report.original_url}
              </p>
            </div>
          </div>

          {/* Large Risk Score Meter */}
          <div className="flex shrink-0 flex-col items-start justify-center rounded-xl border border-slate-800 bg-navy-950/80 p-5 lg:w-64 lg:items-center">
            <span className="text-xs font-semibold uppercase tracking-wider text-slate-400">
              Heuristic Risk Score
            </span>
            <div className="mt-1 flex items-baseline gap-1">
              <span className={`font-mono text-5xl font-bold ${theme.text}`}>
                {report.risk_score}
              </span>
              <span className="font-mono text-lg text-slate-500">/100</span>
            </div>

            {/* Visual Risk Meter */}
            <div className="mt-4 w-full">
              <div className="h-2.5 w-full overflow-hidden rounded-full bg-slate-800">
                <div
                  className={`h-full rounded-full transition-all duration-500 ${theme.bar}`}
                  style={{ width: `${Math.max(4, report.risk_score)}%` }}
                />
              </div>
              <div className="mt-1.5 flex justify-between text-[10px] font-medium text-slate-500">
                <span>0 Low</span>
                <span>30 Med</span>
                <span>60 High</span>
                <span>100</span>
              </div>
            </div>
          </div>
        </div>

        {/* Action Buttons */}
        <div className="no-print mt-5 flex flex-wrap items-center justify-end gap-2.5 border-t border-slate-800/80 pt-4">
          {isHttpUrl && (
            <button
              type="button"
              onClick={() => {
                setVtPromptOpen((prev) => !prev);
                setVtError('');
              }}
              className="btn-secondary text-xs"
            >
              <ExternalLink className="h-3.5 w-3.5 text-blue-400" />
              Optional: Check VirusTotal
            </button>
          )}
          <button type="button" onClick={handleCopyReport} className="btn-secondary text-xs">
            {copied ? (
              <>
                <Check className="h-3.5 w-3.5 text-emerald-400" />
                Report Copied
              </>
            ) : (
              <>
                <Copy className="h-3.5 w-3.5" />
                Copy Report
              </>
            )}
          </button>
          <button type="button" onClick={handlePrint} className="btn-secondary text-xs">
            <Printer className="h-3.5 w-3.5" />
            Print Report
          </button>
        </div>

        {vtPromptOpen && (
          <div className="no-print mt-4 rounded-lg border border-amber-500/30 bg-amber-500/10 p-4 text-xs text-amber-100">
            <p className="font-semibold text-amber-300">
              External Lookup Notice — VirusTotal
            </p>
            <p className="mt-1 leading-relaxed text-slate-300">
              Regular PhishGuard scans run 100% locally and never contact external servers. If you
              proceed, this URL will be sent to VirusTotal&apos;s external API.
            </p>
            <div className="mt-3 flex flex-wrap items-center gap-2">
              <button
                type="button"
                onClick={handleVirusTotalLookup}
                disabled={vtLoading}
                className="btn-primary px-3.5 py-1.5 text-xs"
              >
                {vtLoading ? (
                  <>
                    <Loader2 className="h-3.5 w-3.5 animate-spin" />
                    Checking VirusTotal...
                  </>
                ) : (
                  'Send URL to VirusTotal'
                )}
              </button>
              <button
                type="button"
                onClick={() => setVtPromptOpen(false)}
                className="btn-secondary px-3 py-1.5 text-xs"
              >
                Cancel
              </button>
            </div>
          </div>
        )}

        {vtError && (
          <div className="no-print mt-3 rounded-lg border border-red-500/30 bg-red-500/10 p-3 text-xs text-red-300">
            {vtError}
          </div>
        )}

        {vtResult && (
          <div className="no-print mt-4 rounded-lg border border-blue-500/30 bg-navy-950/90 p-4 text-xs">
            <p className="font-semibold text-blue-300">VirusTotal Reputation Lookup</p>
            <p className="mt-1 text-slate-300">{vtResult.message}</p>
            {vtResult.stats && (
              <div className="mt-2.5 flex flex-wrap gap-3 font-mono text-[11px]">
                <span className="rounded bg-red-500/15 px-2 py-1 text-red-300">
                  Malicious: {vtResult.stats.malicious ?? 0}
                </span>
                <span className="rounded bg-amber-500/15 px-2 py-1 text-amber-300">
                  Suspicious: {vtResult.stats.suspicious ?? 0}
                </span>
                <span className="rounded bg-emerald-500/15 px-2 py-1 text-emerald-300">
                  Harmless: {vtResult.stats.harmless ?? 0}
                </span>
                <span className="rounded bg-slate-800 px-2 py-1 text-slate-300">
                  Undetected: {vtResult.stats.undetected ?? 0}
                </span>
              </div>
            )}
          </div>
        )}
      </div>

      {report.upi_details && (
        <div className="soc-card print-surface p-6">
          <h3 className="print-text-dark mb-4 flex items-center gap-2 text-base font-semibold text-white">
            <IndianRupee className="h-4 w-4 text-blue-400" />
            UPI Payment Details
          </h3>
          <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
            <div className="rounded-lg border border-slate-800 bg-navy-950/70 p-3.5">
              <p className="text-xs text-slate-400">Payee UPI ID (pa)</p>
              <p className="mt-1 break-all font-mono text-sm text-slate-100">
                {report.upi_details.payee_vpa || 'Missing'}
              </p>
            </div>
            <div className="rounded-lg border border-slate-800 bg-navy-950/70 p-3.5">
              <p className="text-xs text-slate-400">Payee Name (pn)</p>
              <p className="mt-1 text-sm text-slate-100">
                {report.upi_details.payee_name || 'Not specified'}
              </p>
            </div>
            <div className="rounded-lg border border-slate-800 bg-navy-950/70 p-3.5">
              <p className="text-xs text-slate-400">Amount (am)</p>
              <p className="mt-1 font-mono text-sm text-slate-100">
                {report.upi_details.amount
                  ? `${report.upi_details.currency || 'INR'} ${report.upi_details.amount}`
                  : 'Open / User-entered'}
              </p>
            </div>
            <div className="rounded-lg border border-slate-800 bg-navy-950/70 p-3.5">
              <p className="text-xs text-slate-400">Transaction Note (tn)</p>
              <p className="mt-1 text-sm text-slate-100">
                {report.upi_details.note || 'None'}
              </p>
            </div>
          </div>
        </div>
      )}

      {/* Important Disclaimer */}
      <div className="flex items-start gap-3 rounded-xl border border-blue-500/30 bg-blue-500/10 p-4 text-sm text-blue-100">
        <Info className="mt-0.5 h-5 w-5 shrink-0 text-blue-400" />
        <div>
          <p className="font-semibold text-blue-300">Important Analysis Disclaimer</p>
          <p className="mt-0.5 text-xs leading-relaxed text-slate-300">{report.disclaimer}</p>
        </div>
      </div>

      {/* Structural URL Telemetry Grid */}
      <div className="soc-card print-surface p-6">
        <h3 className="print-text-dark mb-4 flex items-center gap-2 text-base font-semibold text-white">
          <Globe className="h-4 w-4 text-blue-400" />
          Extracted URL Attributes
        </h3>

        <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
          <div className="rounded-lg border border-slate-800 bg-navy-950/70 p-3.5">
            <p className="text-xs text-slate-400">Extracted Hostname</p>
            <p className="mt-1 truncate font-mono text-sm font-medium text-slate-100" title={report.hostname}>
              {report.hostname}
            </p>
          </div>

          <div className="rounded-lg border border-slate-800 bg-navy-950/70 p-3.5">
            <p className="text-xs text-slate-400">Domain Name</p>
            <p className="mt-1 truncate font-mono text-sm font-medium text-slate-100" title={report.domain}>
              {report.domain}
            </p>
          </div>

          <div className="rounded-lg border border-slate-800 bg-navy-950/70 p-3.5">
            <p className="text-xs text-slate-400">Transport Security</p>
            <p className="mt-1 flex items-center gap-1.5 text-sm font-medium">
              {report.is_https ? (
                <span className="inline-flex items-center gap-1.5 text-emerald-400">
                  <Lock className="h-3.5 w-3.5" /> HTTPS Enabled
                </span>
              ) : (
                <span className="inline-flex items-center gap-1.5 text-amber-400">
                  <Unlock className="h-3.5 w-3.5" /> HTTP Only
                </span>
              )}
            </p>
          </div>

          <div className="rounded-lg border border-slate-800 bg-navy-950/70 p-3.5">
            <p className="text-xs text-slate-400">URL Length</p>
            <p className="mt-1 font-mono text-sm font-medium text-slate-100">
              {report.url_length} characters
            </p>
          </div>

          <div className="rounded-lg border border-slate-800 bg-navy-950/70 p-3.5">
            <p className="text-xs text-slate-400">Subdomain Count</p>
            <p className="mt-1 font-mono text-sm font-medium text-slate-100">
              {report.subdomain_count} subdomain{report.subdomain_count === 1 ? '' : 's'}
            </p>
          </div>

          <div className="rounded-lg border border-slate-800 bg-navy-950/70 p-3.5">
            <p className="text-xs text-slate-400">IP-Based Hostname</p>
            <p className={`mt-1 text-sm font-medium ${report.is_ip_address ? 'text-red-400' : 'text-slate-200'}`}>
              {report.is_ip_address ? 'Detected (Raw IP)' : 'No'}
            </p>
          </div>

          <div className="rounded-lg border border-slate-800 bg-navy-950/70 p-3.5">
            <p className="text-xs text-slate-400">URL Shortener</p>
            <p className={`mt-1 text-sm font-medium ${report.is_shortener ? 'text-amber-400' : 'text-slate-200'}`}>
              {report.is_shortener ? 'Detected' : 'No'}
            </p>
          </div>

          <div className="rounded-lg border border-slate-800 bg-navy-950/70 p-3.5">
            <p className="text-xs text-slate-400">Punycode / @ Masking</p>
            <p
              className={`mt-1 text-sm font-medium ${
                report.is_punycode || report.has_at_symbol ? 'text-red-400' : 'text-slate-200'
              }`}
            >
              {report.is_punycode && report.has_at_symbol
                ? 'Punycode + @'
                : report.is_punycode
                  ? 'Punycode (xn--)'
                  : report.has_at_symbol
                    ? "'@' Symbol Found"
                    : 'None'}
            </p>
          </div>
        </div>

        {/* Keyword, Symbol, and Pattern Pills */}
        <div className="mt-4 grid gap-3 md:grid-cols-3">
          <div className="rounded-lg border border-slate-800 bg-navy-950/60 p-3.5">
            <p className="text-xs font-medium text-slate-400">Suspicious Keywords</p>
            {report.suspicious_keywords?.length ? (
              <div className="mt-2 flex flex-wrap gap-1.5">
                {report.suspicious_keywords.map((kw) => (
                  <span
                    key={kw}
                    className="rounded border border-amber-500/30 bg-amber-500/10 px-2 py-0.5 font-mono text-xs text-amber-300"
                  >
                    {kw}
                  </span>
                ))}
              </div>
            ) : (
              <p className="mt-1.5 text-xs text-slate-500">None detected</p>
            )}
          </div>

          <div className="rounded-lg border border-slate-800 bg-navy-950/60 p-3.5">
            <p className="text-xs font-medium text-slate-400">Suspicious Symbols</p>
            {report.suspicious_symbols?.length ? (
              <ul className="mt-2 space-y-1 text-xs text-amber-300">
                {report.suspicious_symbols.map((sym) => (
                  <li key={sym} className="font-mono">
                    • {sym}
                  </li>
                ))}
              </ul>
            ) : (
              <p className="mt-1.5 text-xs text-slate-500">None detected</p>
            )}
          </div>

          <div className="rounded-lg border border-slate-800 bg-navy-950/60 p-3.5">
            <p className="text-xs font-medium text-slate-400">Suspicious Domain Patterns</p>
            {report.suspicious_patterns?.length ? (
              <ul className="mt-2 space-y-1 text-xs text-amber-300">
                {report.suspicious_patterns.map((pat) => (
                  <li key={pat}>• {pat}</li>
                ))}
              </ul>
            ) : (
              <p className="mt-1.5 text-xs text-slate-500">None detected</p>
            )}
          </div>
        </div>
      </div>

      {/* Detected vs Positive Indicators */}
      <div className="grid gap-6 lg:grid-cols-2">
        <div className="soc-card print-surface p-6">
          <h3 className="print-text-dark mb-4 flex items-center gap-2 text-base font-semibold text-white">
            <ShieldAlert className="h-4 w-4 text-red-400" />
            Detected Risk Indicators ({report.detected_indicators?.length || 0})
          </h3>

          {report.detected_indicators?.length ? (
            <div className="space-y-3">
              {report.detected_indicators.map((ind) => {
                const sevStyle =
                  ind.severity === 'high'
                    ? 'border-red-500/30 bg-red-500/10 text-red-300'
                    : ind.severity === 'medium'
                      ? 'border-amber-500/30 bg-amber-500/10 text-amber-300'
                      : 'border-slate-700 bg-slate-800/50 text-slate-300';

                return (
                  <div
                    key={ind.id}
                    className="rounded-lg border border-slate-800 bg-navy-950/70 p-4"
                  >
                    <div className="flex items-start justify-between gap-2">
                      <div className="flex items-center gap-2">
                        <AlertCircle
                          className={`h-4 w-4 shrink-0 ${
                            ind.severity === 'high'
                              ? 'text-red-400'
                              : ind.severity === 'medium'
                                ? 'text-amber-400'
                                : 'text-slate-400'
                          }`}
                        />
                        <h4 className="text-sm font-semibold text-slate-100">{ind.title}</h4>
                      </div>
                      <span className={`shrink-0 rounded border px-2 py-0.5 font-mono text-[11px] font-semibold ${sevStyle}`}>
                        +{ind.weight} pts
                      </span>
                    </div>
                    <p className="mt-2 text-xs leading-relaxed text-slate-400">
                      {ind.description}
                    </p>
                  </div>
                );
              })}
            </div>
          ) : (
            <div className="rounded-lg border border-emerald-500/20 bg-emerald-500/5 p-5 text-center">
              <CheckCircle2 className="mx-auto h-7 w-7 text-emerald-400" />
              <p className="mt-2 text-sm font-medium text-emerald-300">
                No heuristic risk indicators triggered
              </p>
              <p className="mt-1 text-xs text-slate-400">
                Still remember to confirm the domain spelling and sender identity manually.
              </p>
            </div>
          )}
        </div>

        <div className="space-y-6">
          {/* Positive Indicators */}
          <div className="soc-card print-surface p-6">
            <h3 className="print-text-dark mb-4 flex items-center gap-2 text-base font-semibold text-white">
              <CheckCircle2 className="h-4 w-4 text-emerald-400" />
              Positive Security Indicators ({report.positive_indicators?.length || 0})
            </h3>

            {report.positive_indicators?.length ? (
              <div className="space-y-2.5">
                {report.positive_indicators.map((pos) => (
                  <div
                    key={pos.id}
                    className="rounded-lg border border-emerald-500/20 bg-emerald-500/5 p-3.5"
                  >
                    <p className="text-sm font-medium text-emerald-300">{pos.title}</p>
                    <p className="mt-1 text-xs leading-relaxed text-slate-400">
                      {pos.description}
                    </p>
                  </div>
                ))}
              </div>
            ) : (
              <p className="text-xs text-slate-400">
                No positive structural attributes were recorded for this URL.
              </p>
            )}
          </div>

          {/* Recommendations */}
          <div className="soc-card print-surface p-6">
            <h3 className="print-text-dark mb-3 text-base font-semibold text-white">
              Security Recommendations
            </h3>
            <ul className="space-y-2.5">
              {(report.recommendations || []).map((rec, idx) => (
                <li
                  key={idx}
                  className="flex items-start gap-2.5 rounded-lg border border-slate-800/80 bg-navy-950/60 p-3 text-xs leading-relaxed text-slate-300"
                >
                  <span className="mt-0.5 flex h-4 w-4 shrink-0 items-center justify-center rounded-full bg-blue-500/20 font-mono text-[10px] font-bold text-blue-400">
                    {idx + 1}
                  </span>
                  <span>{rec}</span>
                </li>
              ))}
            </ul>
          </div>
        </div>
      </div>
    </div>
  );
}
