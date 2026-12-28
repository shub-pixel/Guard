import { useState } from 'react';
import {
  AlertCircle,
  Globe,
  Languages,
  Loader2,
  Mail,
  QrCode,
  ScanSearch,
  Shield,
  Upload,
} from 'lucide-react';
import AnalysisReport from '../components/AnalysisReport';
import RiskBadge from '../components/RiskBadge';
import {
  extractApiError,
  scanMessage,
  scanQrPayload,
  scanUrl,
  validateUrlInput,
} from '../services/api';

const SAMPLE_URLS = [
  {
    label: 'Clean HTTPS',
    url: 'https://www.example.com/security-overview',
  },
  {
    label: 'Backslash @ Trick',
    url: 'http://evil.com\\@google.com',
  },
  {
    label: 'Typosquatting',
    url: 'https://virusotal.com',
  },
  {
    label: 'Indian Bank Spoof',
    url: 'http://sbi-kyc-update.example.xyz/login/verify',
  },
];

const SAMPLE_MESSAGE =
  'Dear Customer, your SBI YONO account will be blocked within 24 hours due to pending PAN KYC update. Click http://sbi-kyc-update.example.xyz/login immediately or pay verification refund via upi://pay?pa=sbi.kyc@ybl&pn=SBI%20Helpdesk&am=1999&tn=KYC%20Refund';

const SAMPLE_UPI =
  'upi://pay?pa=refund.desk@okaxis&pn=Paytm%20Cashback%20Helpdesk&am=4999&tn=Claim%20Refund';

const LANG_OPTIONS = [
  { code: 'en', label: 'English' },
  { code: 'hi', label: 'हिंदी (Hindi)' },
  { code: 'mr', label: 'मराठी (Marathi)' },
];

export default function ScannerPage() {
  const [mode, setMode] = useState('url'); // 'url' | 'message' | 'qr'
  const [lang, setLang] = useState('en');

  const [url, setUrl] = useState('');
  const [messageText, setMessageText] = useState('');
  const [qrPayload, setQrPayload] = useState('');

  const [validationError, setValidationError] = useState('');
  const [loading, setLoading] = useState(false);
  const [report, setReport] = useState(null);
  const [messageReport, setMessageReport] = useState(null);

  const resetResults = () => {
    setValidationError('');
    setReport(null);
    setMessageReport(null);
  };

  const handleSubmit = async (e) => {
    e.preventDefault();
    setValidationError('');
    setReport(null);
    setMessageReport(null);

    if (mode === 'url') {
      const check = validateUrlInput(url);
      if (!check.valid) {
        setValidationError(check.error);
        return;
      }
      setLoading(true);
      try {
        const data = await scanUrl(check.normalizedUrl, lang);
        setReport(data);
      } catch (err) {
        setValidationError(extractApiError(err));
      } finally {
        setLoading(false);
      }
      return;
    }

    if (mode === 'message') {
      if (!messageText.trim()) {
        setValidationError('Please paste an SMS or email message to scan.');
        return;
      }
      setLoading(true);
      try {
        const data = await scanMessage(messageText, lang);
        setMessageReport(data);
      } catch (err) {
        setValidationError(extractApiError(err));
      } finally {
        setLoading(false);
      }
      return;
    }

    if (!qrPayload.trim()) {
      setValidationError('Please paste a decoded QR URL/UPI link or upload a QR image.');
      return;
    }
    setLoading(true);
    try {
      const data = await scanQrPayload(qrPayload, lang);
      setReport(data);
    } catch (err) {
      setValidationError(extractApiError(err));
    } finally {
      setLoading(false);
    }
  };

  const handleQrImageUpload = async (e) => {
    const file = e.target.files?.[0];
    if (!file) return;
    setValidationError('');

    if (typeof window.BarcodeDetector === 'undefined') {
      setValidationError(
        'Your browser does not support built-in QR image decoding. Please paste the decoded QR URL or upi:// link directly below.'
      );
      return;
    }

    try {
      const detector = new window.BarcodeDetector({ formats: ['qr_code'] });
      const bitmap = await createImageBitmap(file);
      const codes = await detector.detect(bitmap);
      if (!codes.length || !codes[0].rawValue) {
        setValidationError('No QR code could be decoded from that image.');
        return;
      }
      setQrPayload(codes[0].rawValue);
    } catch {
      setValidationError('Could not decode QR image. Please paste the QR payload text directly.');
    }
  };

  return (
    <div className="mx-auto max-w-6xl space-y-8 px-4 py-10 sm:px-6 lg:px-8">
      {/* Header */}
      <div className="no-print flex flex-col justify-between gap-4 border-b border-slate-800/80 pb-6 sm:flex-row sm:items-end">
        <div>
          <div className="inline-flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wider text-blue-400">
            <Shield className="h-3.5 w-3.5" />
            Static Heuristic Engine
          </div>
          <h1 className="mt-1.5 text-3xl font-bold text-white">URL, Message &amp; UPI Scanner</h1>
          <p className="mt-1.5 max-w-2xl text-sm text-slate-400">
            Inspect URLs, full SMS/email messages, or UPI &amp; QR payloads statically without ever
            visiting target links.
          </p>
        </div>

        {/* Language Toggle */}
        <div className="flex items-center gap-2">
          <Languages className="h-4 w-4 text-slate-400" />
          <label htmlFor="scanner-lang" className="text-xs text-slate-400">
            Results:
          </label>
          <select
            id="scanner-lang"
            value={lang}
            onChange={(e) => setLang(e.target.value)}
            className="soc-input w-auto py-1.5 text-xs"
          >
            {LANG_OPTIONS.map((opt) => (
              <option key={opt.code} value={opt.code}>
                {opt.label}
              </option>
            ))}
          </select>
        </div>
      </div>

      {/* Mode Tabs + Input Card */}
      <div className="no-print soc-card p-6">
        <div className="mb-5 flex flex-wrap gap-2 border-b border-slate-800 pb-4">
          <button
            type="button"
            onClick={() => {
              setMode('url');
              resetResults();
            }}
            className={`inline-flex items-center gap-2 rounded-lg px-3.5 py-2 text-xs font-semibold transition-colors ${
              mode === 'url'
                ? 'bg-blue-600 text-white'
                : 'border border-slate-800 bg-navy-950 text-slate-300 hover:text-white'
            }`}
          >
            <Globe className="h-3.5 w-3.5" />
            Single URL
          </button>
          <button
            type="button"
            onClick={() => {
              setMode('message');
              resetResults();
            }}
            className={`inline-flex items-center gap-2 rounded-lg px-3.5 py-2 text-xs font-semibold transition-colors ${
              mode === 'message'
                ? 'bg-blue-600 text-white'
                : 'border border-slate-800 bg-navy-950 text-slate-300 hover:text-white'
            }`}
          >
            <Mail className="h-3.5 w-3.5" />
            SMS / Email Message
          </button>
          <button
            type="button"
            onClick={() => {
              setMode('qr');
              resetResults();
            }}
            className={`inline-flex items-center gap-2 rounded-lg px-3.5 py-2 text-xs font-semibold transition-colors ${
              mode === 'qr'
                ? 'bg-blue-600 text-white'
                : 'border border-slate-800 bg-navy-950 text-slate-300 hover:text-white'
            }`}
          >
            <QrCode className="h-3.5 w-3.5" />
            QR Code / UPI Link
          </button>
        </div>

        <form onSubmit={handleSubmit} className="space-y-4">
          {mode === 'url' && (
            <>
              <label htmlFor="scanner-url-input" className="block text-sm font-medium text-slate-200">
                Target Website URL
              </label>
              <div className="flex flex-col gap-3 sm:flex-row">
                <div className="relative flex-1">
                  <ScanSearch className="pointer-events-none absolute left-3.5 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-500" />
                  <input
                    id="scanner-url-input"
                    type="text"
                    value={url}
                    onChange={(e) => {
                      setUrl(e.target.value);
                      if (validationError) setValidationError('');
                    }}
                    placeholder="https://example.com/login or http://evil.com\@google.com"
                    className="soc-input pl-10 font-mono"
                  />
                </div>
                <button type="submit" disabled={loading} className="btn-primary shrink-0 px-6">
                  {loading ? (
                    <>
                      <Loader2 className="h-4 w-4 animate-spin" />
                      Scanning URL...
                    </>
                  ) : (
                    <>
                      <ScanSearch className="h-4 w-4" />
                      Analyze URL
                    </>
                  )}
                </button>
              </div>
              <div className="flex flex-wrap items-center gap-2 pt-1 text-xs text-slate-400">
                <span>Load safe sample:</span>
                {SAMPLE_URLS.map((sample) => (
                  <button
                    key={sample.label}
                    type="button"
                    onClick={() => {
                      setUrl(sample.url);
                      setValidationError('');
                    }}
                    className="rounded-md border border-slate-700/80 bg-navy-950 px-2.5 py-1 text-slate-300 transition-colors hover:border-blue-500/50 hover:text-blue-300"
                  >
                    {sample.label}
                  </button>
                ))}
              </div>
            </>
          )}

          {mode === 'message' && (
            <>
              <label
                htmlFor="scanner-message-input"
                className="block text-sm font-medium text-slate-200"
              >
                Paste Full SMS, WhatsApp, or Email Message
              </label>
              <textarea
                id="scanner-message-input"
                rows={4}
                value={messageText}
                onChange={(e) => {
                  setMessageText(e.target.value);
                  if (validationError) setValidationError('');
                }}
                placeholder="Paste the entire suspicious SMS or email here. LinkSecure will extract and inspect every link inside it..."
                className="soc-input font-mono text-xs"
              />
              <div className="flex flex-wrap items-center justify-between gap-3">
                <button
                  type="button"
                  onClick={() => {
                    setMessageText(SAMPLE_MESSAGE);
                    setValidationError('');
                  }}
                  className="rounded-md border border-slate-700/80 bg-navy-950 px-3 py-1.5 text-xs text-slate-300 hover:border-blue-500/50 hover:text-blue-300"
                >
                  Load Indian KYC Scam SMS Sample
                </button>
                <button type="submit" disabled={loading} className="btn-primary px-6">
                  {loading ? (
                    <>
                      <Loader2 className="h-4 w-4 animate-spin" />
                      Scanning Message...
                    </>
                  ) : (
                    <>
                      <Mail className="h-4 w-4" />
                      Scan Message &amp; Links
                    </>
                  )}
                </button>
              </div>
            </>
          )}

          {mode === 'qr' && (
            <>
              <div className="flex flex-wrap items-center justify-between gap-2">
                <label
                  htmlFor="scanner-qr-input"
                  className="block text-sm font-medium text-slate-200"
                >
                  Decoded QR Payload or <span className="font-mono text-blue-300">upi://</span> Deep Link
                </label>
                <label className="btn-secondary cursor-pointer px-3 py-1.5 text-xs">
                  <Upload className="h-3.5 w-3.5" />
                  Decode QR Image
                  <input
                    type="file"
                    accept="image/*"
                    onChange={handleQrImageUpload}
                    className="hidden"
                  />
                </label>
              </div>
              <div className="flex flex-col gap-3 sm:flex-row">
                <input
                  id="scanner-qr-input"
                  type="text"
                  value={qrPayload}
                  onChange={(e) => {
                    setQrPayload(e.target.value);
                    if (validationError) setValidationError('');
                  }}
                  placeholder="upi://pay?pa=name@okaxis&pn=Merchant&am=500 or https://..."
                  className="soc-input flex-1 font-mono"
                />
                <button type="submit" disabled={loading} className="btn-primary shrink-0 px-6">
                  {loading ? (
                    <>
                      <Loader2 className="h-4 w-4 animate-spin" />
                      Inspecting...
                    </>
                  ) : (
                    <>
                      <QrCode className="h-4 w-4" />
                      Analyze QR / UPI
                    </>
                  )}
                </button>
              </div>
              <div className="flex flex-wrap items-center gap-2 pt-1 text-xs text-slate-400">
                <span>Load sample:</span>
                <button
                  type="button"
                  onClick={() => {
                    setQrPayload(SAMPLE_UPI);
                    setValidationError('');
                  }}
                  className="rounded-md border border-slate-700/80 bg-navy-950 px-2.5 py-1 text-slate-300 hover:border-blue-500/50 hover:text-blue-300"
                >
                  Suspicious UPI Refund QR
                </button>
              </div>
            </>
          )}

          {validationError && (
            <div
              role="alert"
              className="flex items-center gap-2 rounded-lg border border-red-500/30 bg-red-500/10 px-4 py-2.5 text-sm text-red-300"
            >
              <AlertCircle className="h-4 w-4 shrink-0" />
              <span>{validationError}</span>
            </div>
          )}
        </form>
      </div>

      {/* Loading State */}
      {loading && (
        <div className="soc-card flex flex-col items-center justify-center py-14 text-center">
          <Loader2 className="h-8 w-8 animate-spin text-blue-400" />
          <p className="mt-3 text-sm font-medium text-slate-200">
            Running static heuristics...
          </p>
        </div>
      )}

      {/* Single URL or QR/UPI Report */}
      {!loading && report && <AnalysisReport report={report} />}

      {/* Multi-Link SMS/Email Message Report */}
      {!loading && messageReport && (
        <div className="space-y-6">
          <div className="soc-card p-6">
            <div className="flex flex-wrap items-center justify-between gap-4">
              <div>
                <RiskBadge
                  level={messageReport.risk_level}
                  label={messageReport.risk_level_label}
                  size="lg"
                />
                <p className="mt-2 text-sm text-slate-300">
                  Extracted <strong className="text-white">{messageReport.links_found}</strong>{' '}
                  link(s) and evaluated SMS/email social-engineering patterns.
                </p>
              </div>
              <div className="rounded-xl border border-slate-800 bg-navy-950 px-5 py-3 text-center">
                <p className="text-[11px] uppercase tracking-wider text-slate-400">
                  Message Risk Score
                </p>
                <p className="font-mono text-3xl font-bold text-white">
                  {messageReport.risk_score}
                  <span className="text-sm text-slate-500">/100</span>
                </p>
              </div>
            </div>

            {messageReport.message_indicators?.length > 0 && (
              <div className="mt-5 space-y-2.5">
                <h3 className="text-sm font-semibold text-white">
                  Message-Level Scam Indicators
                </h3>
                {messageReport.message_indicators.map((ind) => (
                  <div
                    key={ind.id}
                    className="rounded-lg border border-amber-500/30 bg-amber-500/10 p-3.5 text-xs"
                  >
                    <p className="font-semibold text-amber-200">
                      {ind.title} (+{ind.weight} pts)
                    </p>
                    <p className="mt-1 text-slate-300">{ind.description}</p>
                  </div>
                ))}
              </div>
            )}

            <div className="mt-5 space-y-2">
              <h3 className="text-sm font-semibold text-white">Recommendations</h3>
              <ul className="space-y-1.5 text-xs text-slate-300">
                {messageReport.recommendations?.map((rec, i) => (
                  <li key={i}>• {rec}</li>
                ))}
              </ul>
            </div>
          </div>

          {messageReport.link_results?.map((item, idx) => (
            <div key={item.link + idx} className="space-y-3">
              <h3 className="text-sm font-semibold text-blue-300">
                Extracted Link #{idx + 1}: <span className="font-mono">{item.link}</span>
              </h3>
              {item.valid && item.report ? (
                <AnalysisReport report={item.report} />
              ) : (
                <div className="soc-card border-red-500/30 p-4 text-xs text-red-300">
                  Could not analyze link: {item.error}
                </div>
              )}
            </div>
          ))}
        </div>
      )}

      {/* Empty Initial State */}
      {!loading && !report && !messageReport && (
        <div className="soc-card border-dashed p-10 text-center">
          <ScanSearch className="mx-auto h-10 w-10 text-slate-500" />
          <h2 className="mt-3 text-base font-semibold text-slate-200">
            Ready to Inspect URLs, Messages, or UPI/QR Links
          </h2>
          <p className="mx-auto mt-1.5 max-w-lg text-xs leading-relaxed text-slate-400">
            Choose a scan mode above and select English, हिंदी, or मराठी for localized results.
          </p>
        </div>
      )}
    </div>
  );
}
