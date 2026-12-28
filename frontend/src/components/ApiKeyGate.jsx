import { useState } from 'react';
import { AlertCircle, Eye, EyeOff, KeyRound, Loader2, Lock } from 'lucide-react';
import { extractApiError, setStoredApiKey, verifyApiKey } from '../services/api';

const IS_LOCALHOST =
  typeof window !== 'undefined' &&
  (window.location.hostname === 'localhost' || window.location.hostname === '127.0.0.1');

export default function ApiKeyGate({ onAuthenticated, title = 'Analyst Authentication Required' }) {
  const [apiKey, setApiKey] = useState('');
  const [showKey, setShowKey] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');

  const submitKey = async (rawKey) => {
    const cleaned = rawKey.trim();
    setError('');
    if (!cleaned) {
      setError('Please enter the analyst API key.');
      return;
    }

    setLoading(true);
    try {
      await verifyApiKey(cleaned);
      setStoredApiKey(cleaned);
      onAuthenticated?.();
    } catch (err) {
      setError(extractApiError(err));
    } finally {
      setLoading(false);
    }
  };

  const handleSubmit = async (e) => {
    e.preventDefault();
    await submitKey(apiKey);
  };

  return (
    <div className="soc-card mx-auto max-w-lg border-blue-500/30 p-6 sm:p-8">
      <div className="flex items-center gap-3">
        <div className="flex h-10 w-10 items-center justify-center rounded-lg border border-blue-500/30 bg-blue-500/15 text-blue-400">
          <Lock className="h-5 w-5" />
        </div>
        <div>
          <h2 className="text-lg font-bold text-white">{title}</h2>
          <p className="text-xs text-slate-400">
            Scan history and analytics are protected so strangers cannot read or delete records.
          </p>
        </div>
      </div>

      <form onSubmit={handleSubmit} className="mt-5 space-y-4">
        <div>
          <label htmlFor="analyst-api-key" className="block text-xs font-medium text-slate-300">
            Analyst API Key (<span className="font-mono text-slate-400">X-API-Key</span>)
          </label>
          <div className="relative mt-1.5">
            <KeyRound className="pointer-events-none absolute left-3.5 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-500" />
            <input
              id="analyst-api-key"
              type={showKey ? 'text' : 'password'}
              value={apiKey}
              onChange={(e) => {
                setApiKey(e.target.value);
                if (error) setError('');
              }}
              placeholder={
                IS_LOCALHOST
                  ? 'Enter phishguard-dev-key (or your PHISHGUARD_API_KEY)'
                  : 'Enter PHISHGUARD_API_KEY from your Render Environment tab'
              }
              className="soc-input pl-10 pr-10 font-mono"
            />
            <button
              type="button"
              onClick={() => setShowKey((prev) => !prev)}
              aria-label={showKey ? 'Hide API key' : 'Show API key'}
              className="absolute right-3 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-200"
            >
              {showKey ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
            </button>
          </div>
        </div>

        {error && (
          <div
            role="alert"
            className="flex items-center gap-2 rounded-lg border border-red-500/30 bg-red-500/10 px-3.5 py-2 text-xs text-red-300"
          >
            <AlertCircle className="h-4 w-4 shrink-0" />
            <span>{error}</span>
          </div>
        )}

        <div className="flex flex-col gap-2 sm:flex-row">
          <button type="submit" disabled={loading} className="btn-primary flex-1 text-sm">
            {loading ? (
              <>
                <Loader2 className="h-4 w-4 animate-spin" />
                Verifying Key...
              </>
            ) : (
              'Unlock Protected Data'
            )}
          </button>

          {IS_LOCALHOST && (
            <button
              type="button"
              disabled={loading}
              onClick={() => {
                setApiKey('phishguard-dev-key');
                submitKey('phishguard-dev-key');
              }}
              className="btn-secondary text-xs"
            >
              Use Local Dev Key
            </button>
          )}
        </div>
      </form>
    </div>
  );
}
