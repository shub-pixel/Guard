import { useEffect, useState } from 'react';
import { Link, useLocation, useParams } from 'react-router-dom';
import { AlertCircle, ArrowLeft, Loader2, ScanSearch } from 'lucide-react';
import AnalysisReport from '../components/AnalysisReport';
import ApiKeyGate from '../components/ApiKeyGate';
import { extractApiError, fetchReportById, isAuthError } from '../services/api';

export default function ReportPage() {
  const { scanId } = useParams();
  const location = useLocation();
  const [report, setReport] = useState(location.state?.report || null);
  const [loading, setLoading] = useState(!location.state?.report);
  const [error, setError] = useState('');
  const [needsAuth, setNeedsAuth] = useState(false);

  const loadReport = async () => {
    setLoading(true);
    setError('');
    setNeedsAuth(false);
    try {
      const data = await fetchReportById(scanId);
      setReport(data);
    } catch (err) {
      if (isAuthError(err)) {
        setNeedsAuth(true);
      } else {
        setError(extractApiError(err));
      }
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    if (!location.state?.report || String(location.state.report.id) !== String(scanId)) {
      loadReport();
    } else {
      setReport(location.state.report);
      setLoading(false);
      setError('');
      setNeedsAuth(false);
    }
  }, [scanId, location.state]);

  return (
    <div className="mx-auto max-w-6xl space-y-6 px-4 py-10 sm:px-6 lg:px-8">
      <div className="no-print flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-3">
          <Link to="/history" className="btn-secondary text-xs">
            <ArrowLeft className="h-3.5 w-3.5" />
            Back to History
          </Link>
          <h1 className="text-2xl font-bold text-white">Security Analysis Report</h1>
        </div>
        <Link to="/scanner" className="btn-primary text-xs">
          <ScanSearch className="h-3.5 w-3.5" />
          Scan Another URL
        </Link>
      </div>

      {loading && (
        <div className="soc-card flex flex-col items-center justify-center py-16">
          <Loader2 className="h-8 w-8 animate-spin text-blue-400" />
          <p className="mt-3 text-sm text-slate-300">Loading security report...</p>
        </div>
      )}

      {!loading && needsAuth && (
        <ApiKeyGate
          title="Unlock Saved Report"
          onAuthenticated={() => loadReport()}
        />
      )}

      {!loading && !needsAuth && error && (
        <div className="soc-card border-red-500/30 p-8 text-center">
          <AlertCircle className="mx-auto h-9 w-9 text-red-400" />
          <h2 className="mt-3 text-lg font-semibold text-white">Report Unavailable</h2>
          <p className="mt-1 text-sm text-red-300">{error}</p>
          <Link to="/scanner" className="btn-primary mt-5 inline-flex text-xs">
            Return to Scanner
          </Link>
        </div>
      )}

      {!loading && !error && report && <AnalysisReport report={report} />}
    </div>
  );
}
