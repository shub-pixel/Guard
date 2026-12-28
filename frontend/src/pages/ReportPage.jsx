import { Link, useLocation } from 'react-router-dom';
import { AlertCircle, ArrowLeft, ScanSearch } from 'lucide-react';
import AnalysisReport from '../components/AnalysisReport';

export default function ReportPage() {
  const location = useLocation();
  const report = location.state?.report || null;

  return (
    <div className="mx-auto max-w-6xl space-y-6 px-4 py-10 sm:px-6 lg:px-8">
      <div className="no-print flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-3">
          <Link to="/scanner" className="btn-secondary text-xs">
            <ArrowLeft className="h-3.5 w-3.5" />
            Back to Scanner
          </Link>
          <h1 className="text-2xl font-bold text-white">Security Analysis Report</h1>
        </div>
        <Link to="/scanner" className="btn-primary text-xs">
          <ScanSearch className="h-3.5 w-3.5" />
          Scan Another URL
        </Link>
      </div>

      {!report ? (
        <div className="soc-card border-slate-800 p-8 text-center">
          <AlertCircle className="mx-auto h-9 w-9 text-amber-400" />
          <h2 className="mt-3 text-lg font-semibold text-white">Report Not Cached</h2>
          <p className="mt-1 text-sm text-slate-400">
            Scan history lookup is disabled publicly. Submit a URL in the scanner to generate a
            fresh report.
          </p>
          <Link to="/scanner" className="btn-primary mt-5 inline-flex text-xs">
            Go to URL Scanner
          </Link>
        </div>
      ) : (
        <AnalysisReport report={report} />
      )}
    </div>
  );
}
