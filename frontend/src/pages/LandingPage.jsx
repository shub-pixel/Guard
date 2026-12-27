import { useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import {
  AlertCircle,
  ArrowRight,
  BarChart3,
  BookOpen,
  CheckCircle2,
  EyeOff,
  FileSearch,
  HelpCircle,
  Loader2,
  Lock,
  ScanSearch,
  Shield,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import { extractApiError, scanUrl, validateUrlInput } from '../services/api';

const HOW_IT_WORKS = [
  {
    step: '01',
    title: 'Submit Any Suspicious Link',
    description:
      'Paste an unfamiliar HTTP or HTTPS URL from an email, SMS, or message into the PhishGuard scanner.',
    icon: FileSearch,
  },
  {
    step: '02',
    title: 'Static Heuristic Inspection',
    description:
      'Our Python engine parses hostname, domain depth, IP usage, Punycode, encoding, and keywords without visiting the page.',
    icon: EyeOff,
  },
  {
    step: '03',
    title: 'Transparent Risk Report',
    description:
      'Receive a weighted 0–100 risk score, plain-English indicator explanations, and practical safety guidance.',
    icon: ShieldCheck,
  },
];

const FEATURES = [
  {
    title: 'Zero-Fetch SSRF-Safe Analysis',
    description:
      'PhishGuard never opens, resolves, or downloads submitted URLs—protecting both users and servers from malicious payloads.',
    icon: Lock,
  },
  {
    title: 'Weighted Heuristic Scoring',
    description:
      'Every risk score (0–100) is transparently computed from observable URL patterns with zero guesswork or random values.',
    icon: ShieldAlert,
  },
  {
    title: 'SOC Analytics & History',
    description:
      'Track historical scans in SQLite, filter by risk category, review past reports, and monitor scanning trends.',
    icon: BarChart3,
  },
  {
    title: 'Awareness & Interactive Quiz',
    description:
      'Build lasting phishing resilience with 10 beginner-friendly guides and a 12-question interactive security quiz.',
    icon: BookOpen,
  },
];

const ILLUSTRATIVE_STATS = [
  {
    value: '90%+',
    label: 'Social engineering entry point',
    note: 'Illustrative industry context: phishing remains one of the most common initial access vectors.',
  },
  {
    value: '11 Checks',
    label: 'Static URL heuristic modules',
    note: 'Built-in Python lexical checks covering protocol, IPs, Punycode, @ masking, subdomains, and keywords.',
  },
  {
    value: '0 Requests',
    label: 'External connections to target URLs',
    note: 'Guaranteed zero-fetch design: PhishGuard never visits or resolves scanned links.',
  },
];

export default function LandingPage() {
  const navigate = useNavigate();
  const [urlInput, setUrlInput] = useState('');
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(false);

  const handleScan = async (e) => {
    e.preventDefault();
    setError('');

    const validation = validateUrlInput(urlInput);
    if (!validation.valid) {
      setError(validation.error);
      return;
    }

    setLoading(true);
    try {
      const report = await scanUrl(validation.normalizedUrl);
      navigate(`/report/${report.id}`, { state: { report } });
    } catch (err) {
      setError(extractApiError(err));
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="space-y-20 pb-20">
      {/* Hero Section */}
      <section className="relative overflow-hidden border-b border-slate-800/80 bg-navy-900/50 py-16 sm:py-24">
        <div className="mx-auto max-w-5xl px-4 text-center sm:px-6 lg:px-8">
          <div className="inline-flex items-center gap-2 rounded-full border border-blue-500/30 bg-blue-500/10 px-3.5 py-1 text-xs font-medium text-blue-300">
            <Shield className="h-3.5 w-3.5" />
            Static Phishing URL Detection &amp; Cybersecurity Awareness
          </div>

          <h1 className="mt-6 text-4xl font-bold tracking-tight text-white sm:text-5xl lg:text-6xl">
            Protect Yourself from Phishing Attacks
          </h1>

          <p className="mx-auto mt-5 max-w-2xl text-base leading-relaxed text-slate-300 sm:text-lg">
            Analyze suspicious URLs, understand potential threats, and browse with greater
            confidence.
          </p>

          {/* Main URL Scan Form */}
          <form onSubmit={handleScan} className="mx-auto mt-10 max-w-3xl">
            <div className="flex flex-col gap-3 rounded-xl border border-slate-700/80 bg-navy-950/90 p-2.5 shadow-xl sm:flex-row sm:items-center">
              <div className="relative flex-1">
                <ScanSearch className="pointer-events-none absolute left-3.5 top-1/2 h-5 w-5 -translate-y-1/2 text-slate-500" />
                <input
                  type="text"
                  value={urlInput}
                  onChange={(e) => {
                    setUrlInput(e.target.value);
                    if (error) setError('');
                  }}
                  placeholder="Paste a URL to inspect (e.g., http://example-login-security.test)"
                  aria-label="URL to scan"
                  className="w-full rounded-lg bg-transparent py-3 pl-11 pr-3 font-mono text-sm text-slate-100 placeholder-slate-500 focus:outline-none"
                />
              </div>
              <button
                type="submit"
                disabled={loading}
                className="btn-primary shrink-0 px-6 py-3 text-sm font-semibold"
              >
                {loading ? (
                  <>
                    <Loader2 className="h-4 w-4 animate-spin" />
                    Analyzing...
                  </>
                ) : (
                  <>
                    Scan URL
                    <ArrowRight className="h-4 w-4" />
                  </>
                )}
              </button>
            </div>

            {error && (
              <div
                role="alert"
                className="mt-3 flex items-center justify-center gap-2 rounded-lg border border-red-500/30 bg-red-500/10 px-4 py-2.5 text-sm text-red-300"
              >
                <AlertCircle className="h-4 w-4 shrink-0" />
                <span>{error}</span>
              </div>
            )}

            <div className="mt-4 flex flex-wrap items-center justify-center gap-2 text-xs text-slate-400">
              <span>Safe test samples:</span>
              {[
                'https://example.com/docs',
                'http://192.0.2.45/login',
                'http://bank.example.com@login.verify.secure.account.example-security.test/auth',
              ].map((sample) => (
                <button
                  key={sample}
                  type="button"
                  onClick={() => {
                    setUrlInput(sample);
                    setError('');
                  }}
                  className="rounded-md border border-slate-800 bg-navy-900 px-2.5 py-1 font-mono text-[11px] text-slate-300 transition-colors hover:border-blue-500/40 hover:text-blue-300"
                >
                  {sample.length > 42 ? `${sample.slice(0, 42)}...` : sample}
                </button>
              ))}
            </div>
          </form>
        </div>
      </section>

      {/* How It Works */}
      <section className="mx-auto max-w-7xl px-4 sm:px-6 lg:px-8">
        <div className="text-center">
          <p className="text-xs font-semibold uppercase tracking-widest text-blue-400">
            Workflow
          </p>
          <h2 className="mt-2 text-2xl font-bold text-white sm:text-3xl">
            How PhishGuard Analyzes Links Safely
          </h2>
        </div>

        <div className="mt-10 grid gap-6 md:grid-cols-3">
          {HOW_IT_WORKS.map(({ step, title, description, icon: Icon }) => (
            <div key={step} className="soc-card-hover p-6">
              <div className="flex items-center justify-between">
                <div className="flex h-10 w-10 items-center justify-center rounded-lg border border-blue-500/30 bg-blue-500/10 text-blue-400">
                  <Icon className="h-5 w-5" />
                </div>
                <span className="font-mono text-xs font-bold text-slate-500">STEP {step}</span>
              </div>
              <h3 className="mt-4 text-lg font-semibold text-white">{title}</h3>
              <p className="mt-2 text-sm leading-relaxed text-slate-400">{description}</p>
            </div>
          ))}
        </div>
      </section>

      {/* Platform Features */}
      <section className="mx-auto max-w-7xl px-4 sm:px-6 lg:px-8">
        <div className="flex flex-col justify-between gap-4 sm:flex-row sm:items-end">
          <div>
            <p className="text-xs font-semibold uppercase tracking-widest text-blue-400">
              Capabilities
            </p>
            <h2 className="mt-2 text-2xl font-bold text-white sm:text-3xl">
              Built for Transparency &amp; Real-World Defense
            </h2>
          </div>
          <Link to="/dashboard" className="btn-secondary self-start text-xs">
            Open SOC Dashboard
            <ArrowRight className="h-3.5 w-3.5" />
          </Link>
        </div>

        <div className="mt-8 grid gap-6 sm:grid-cols-2 lg:grid-cols-4">
          {FEATURES.map(({ title, description, icon: Icon }) => (
            <div key={title} className="soc-card-hover p-5">
              <div className="flex h-9 w-9 items-center justify-center rounded-lg border border-slate-700 bg-navy-950 text-blue-400">
                <Icon className="h-4 w-4" />
              </div>
              <h3 className="mt-4 text-base font-semibold text-white">{title}</h3>
              <p className="mt-2 text-xs leading-relaxed text-slate-400">{description}</p>
            </div>
          ))}
        </div>
      </section>

      {/* Illustrative Security Statistics */}
      <section className="mx-auto max-w-7xl px-4 sm:px-6 lg:px-8">
        <div className="soc-card p-6 sm:p-8">
          <div className="flex flex-col justify-between gap-3 border-b border-slate-800 pb-5 sm:flex-row sm:items-center">
            <div>
              <h2 className="text-xl font-bold text-white">Security Context &amp; Platform Metrics</h2>
              <p className="mt-1 text-xs text-slate-400">
                Live scan telemetry is displayed on the Dashboard from your SQLite database. The
                highlights below are illustrative educational context.
              </p>
            </div>
            <span className="self-start rounded-full border border-amber-500/30 bg-amber-500/10 px-3 py-1 text-[11px] font-medium text-amber-300">
              Illustrative Figures
            </span>
          </div>

          <div className="mt-6 grid gap-6 md:grid-cols-3">
            {ILLUSTRATIVE_STATS.map((stat) => (
              <div
                key={stat.label}
                className="rounded-lg border border-slate-800/80 bg-navy-950/70 p-5"
              >
                <p className="font-mono text-3xl font-bold text-blue-400">{stat.value}</p>
                <p className="mt-1 text-sm font-semibold text-white">{stat.label}</p>
                <p className="mt-2 text-xs leading-relaxed text-slate-400">{stat.note}</p>
              </div>
            ))}
          </div>
        </div>
      </section>

      {/* Cybersecurity Awareness Callout */}
      <section className="mx-auto max-w-7xl px-4 sm:px-6 lg:px-8">
        <div className="soc-card grid items-center gap-8 p-6 sm:p-10 lg:grid-cols-2">
          <div>
            <p className="text-xs font-semibold uppercase tracking-widest text-blue-400">
              Cybersecurity Awareness Center
            </p>
            <h2 className="mt-2 text-2xl font-bold text-white sm:text-3xl">
              Learn to Spot Deceptive Links Before You Click
            </h2>
            <p className="mt-3 text-sm leading-relaxed text-slate-300">
              Tools help, but informed users are the strongest defense. Explore beginner-friendly
              guides on domain spoofing, HTTPS myths, QR code phishing, and multi-factor
              authentication—then test your instincts in our interactive quiz.
            </p>
            <div className="mt-6 flex flex-wrap gap-3">
              <Link to="/awareness" className="btn-primary text-sm">
                <BookOpen className="h-4 w-4" />
                Explore Awareness Center
              </Link>
              <Link to="/quiz" className="btn-secondary text-sm">
                <HelpCircle className="h-4 w-4" />
                Take 12-Question Quiz
              </Link>
            </div>
          </div>

          <div className="grid gap-3 sm:grid-cols-2">
            {[
              'Domain Spoofing & Homographs',
              'Fake Login Page Tactics',
              'HTTPS vs HTTP Myths',
              'QR Code Phishing (Quishing)',
              'Password Manager Defense',
              'Phishing-Resistant MFA',
            ].map((topic) => (
              <div
                key={topic}
                className="flex items-center gap-2.5 rounded-lg border border-slate-800 bg-navy-950/80 px-4 py-3 text-sm text-slate-200"
              >
                <CheckCircle2 className="h-4 w-4 shrink-0 text-emerald-400" />
                <span>{topic}</span>
              </div>
            ))}
          </div>
        </div>
      </section>
    </div>
  );
}
