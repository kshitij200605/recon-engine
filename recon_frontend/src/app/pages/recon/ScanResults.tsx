import { useEffect, useMemo, useState } from 'react';
import { useNavigate, useParams } from 'react-router';
import { AlertTriangle, Clock, Download, FileText, Globe, Play, RefreshCw, Shield, Trash2 } from 'lucide-react';
import { toast } from 'sonner';

import { Finding, getFindingsByScanId } from '../../../api/findings';
import { getScanById, ScanDetailsResponse, startScanNow, deleteScan } from '../../../api/scans';
import { handleApiError } from '../../../utils/errorHandler';
import { formatDateTime } from '../../../utils/date';
import { getAccessToken } from '../../../api/client';
import { API_CONFIG } from '../../../config/api';

function severityOrder(severity: string): number {
  const map: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
  return map[(severity || '').toLowerCase()] ?? 5;
}

async function downloadScanExport(
  scanId: string,
  scan: ScanDetailsResponse,
  findings: Finding[],
  format: 'json' | 'csv',
) {
  try {
    const token = getAccessToken();
    const url = `${API_CONFIG.baseURL}/scans/${encodeURIComponent(scanId)}/export?format=${format}`;
    const res = await fetch(url, {
      headers: {
        Accept: format === 'json' ? 'application/json' : 'text/csv',
        ...(token ? { Authorization: `Bearer ${token}` } : {}),
      },
    });
    if (res.ok) {
      const blob = await res.blob();
      const href = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = href;
      a.download = `scan-${scanId}-export.${format}`;
      a.click();
      URL.revokeObjectURL(href);
      toast.success(`Exported scan as ${format.toUpperCase()}`);
      return;
    }
  } catch {
    // Fall through to client-side generation
  }

  const sortedF = [...findings].sort((a, b) => severityOrder(a.severity) - severityOrder(b.severity));
  if (format === 'json') {
    const payload = {
      exportedAt: new Date().toISOString(),
      scan: { id: scan.id, target: scan.target, scanType: scan.scanType, status: scan.status,
        progress: scan.progress, startedAt: scan.startedAt, completedAt: scan.completedAt,
        duration: scan.duration, findings: scan.findings },
      vulnerabilities: sortedF.map((f) => ({
        id: f.id, severity: f.severity, title: f.title, description: f.description,
        category: (f as any).category ?? '', status: f.status,
        asset: f.asset?.name ?? scan.target, assetType: f.asset?.type ?? 'domain',
        discoveredAt: f.discoveredAt,
      })),
      summary: {
        totalFindings: sortedF.length,
        critical: sortedF.filter((f) => f.severity.toLowerCase() === 'critical').length,
        high: sortedF.filter((f) => f.severity.toLowerCase() === 'high').length,
        medium: sortedF.filter((f) => f.severity.toLowerCase() === 'medium').length,
        low: sortedF.filter((f) => f.severity.toLowerCase() === 'low').length,
      },
    };
    const blob = new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json' });
    const href = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = href;
    a.download = `scan-${scanId}-report.json`;
    a.click();
    URL.revokeObjectURL(href);
    toast.success('Exported scan report as JSON');
  } else {
    const esc = (v: string | number | null | undefined) => {
      const s = String(v ?? '');
      return (s.includes(',') || s.includes('"') || s.includes('\n')) ? `"${s.replace(/"/g, '""')}"` : s;
    };
    const header = 'scan_id,target,scan_type,scan_status,scan_progress,started_at,completed_at,finding_id,severity,title,description,category,finding_status,asset,asset_type,discovered_at';
    const rows = sortedF.length
      ? sortedF.map((f) => [
          esc(scan.id), esc(scan.target), esc(scan.scanType), esc(scan.status), esc(scan.progress),
          esc(scan.startedAt), esc(scan.completedAt), esc(f.id), esc(f.severity), esc(f.title),
          esc(f.description), esc((f as any).category ?? ''), esc(f.status),
          esc(f.asset?.name ?? scan.target), esc(f.asset?.type ?? 'domain'), esc(f.discoveredAt),
        ].join(','))
      : [[esc(scan.id), esc(scan.target), esc(scan.scanType), esc(scan.status), esc(scan.progress),
          esc(scan.startedAt), esc(scan.completedAt), '', '', 'No findings',
          'No vulnerabilities detected', '', '', '', '', ''].join(',')];
    const csv = [header, ...rows].join('\n');
    const blob = new Blob([csv], { type: 'text/csv' });
    const href = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = href;
    a.download = `scan-${scanId}-report.csv`;
    a.click();
    URL.revokeObjectURL(href);
    toast.success('Exported scan report as CSV');
  }
}

function statusColor(status: string) {
  switch ((status || '').toLowerCase()) {
    case 'completed':
      return 'bg-green-100 text-green-700 border border-green-200';
    case 'in_progress':
    case 'running':
      return 'bg-blue-100 text-blue-700 border border-blue-200';
    case 'scheduled':
      return 'bg-purple-100 text-purple-700 border border-purple-200';
    case 'failed':
      return 'bg-red-100 text-red-700 border border-red-200';
    case 'queued':
    case 'pending':
      return 'bg-amber-100 text-amber-700 border border-amber-200';
    default:
      return 'bg-gray-100 text-gray-700 border border-gray-200';
  }
}

function severityBadge(severity: string) {
  const value = (severity || '').toLowerCase();
  switch (value) {
    case 'critical':
      return 'bg-red-100 text-red-700';
    case 'high':
      return 'bg-orange-100 text-orange-700';
    case 'medium':
      return 'bg-yellow-100 text-yellow-700';
    case 'low':
      return 'bg-green-100 text-green-700';
    default:
      return 'bg-gray-100 text-gray-700';
  }
}

export default function ScanResults() {
  const navigate = useNavigate();
  const { id } = useParams();
  const scanId = String(id || '');
  const [exporting, setExporting] = useState(false);
  const [deleting, setDeleting] = useState(false);
  const [showExportMenu, setShowExportMenu] = useState(false);
  const [scan, setScan] = useState<ScanDetailsResponse | null>(null);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [findingsLoading, setFindingsLoading] = useState(false);
  const [findingsError, setFindingsError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let mounted = true;
    let timerId: ReturnType<typeof setTimeout> | null = null;

    const fetchScanData = async (isInitial = false) => {
      if (isInitial) {
        setLoading(true);
        setError(null);
        setFindingsLoading(true);
        setFindingsError(null);
      }

      try {
        const [scanResult, findingsResult] = await Promise.allSettled([
          getScanById(scanId),
          getFindingsByScanId(scanId, { limit: 100 }),
        ]);

        if (!mounted) return;

        let currentStatus = '';
        if (scanResult.status === 'fulfilled') {
          setScan(scanResult.value);
          currentStatus = scanResult.value?.status || '';
        } else if (isInitial) {
          setError('Failed to fetch scan details');
          handleApiError(scanResult.reason);
        }

        if (findingsResult.status === 'fulfilled') {
          const rawFindings = Array.isArray(findingsResult.value?.findings) ? findingsResult.value.findings : [];
          const filtered = rawFindings.filter((finding) => String(finding?.scan?.id || '') === scanId);
          setFindings(filtered.length ? filtered : rawFindings);
        } else if (isInitial) {
          setFindingsError('Failed to fetch scan findings');
          handleApiError(findingsResult.reason);
        }

        if (isInitial) {
          setLoading(false);
          setFindingsLoading(false);
        }

        // If scan is still active (scheduled, queued, or running), poll every 3 seconds
        const activeStatuses = ['scheduled', 'queued', 'pending', 'in_progress', 'running'];
        if (activeStatuses.includes(currentStatus.toLowerCase())) {
          timerId = setTimeout(() => {
            if (mounted) void fetchScanData(false);
          }, 3000);
        }
      } catch {
        if (mounted && isInitial) {
          setError('Failed to load scan');
          setLoading(false);
          setFindingsLoading(false);
        }
      }
    };

    void fetchScanData(true);

    return () => {
      mounted = false;
      if (timerId) clearTimeout(timerId);
    };
  }, [scanId]);

  const sortedFindings = useMemo(
    () => [...findings].sort((a, b) => severityOrder(a.severity) - severityOrder(b.severity)),
    [findings],
  );

  const durationLabel = useMemo(() => {
    if (!scan?.duration) return '—';
    const minutes = Math.round(scan.duration / 60);
    return `${minutes} min`;
  }, [scan]);

  const [runningNow, setRunningNow] = useState(false);

  const handleExport = async (format: 'json' | 'csv') => {
    if (!scan) return;
    setExporting(true);
    setShowExportMenu(false);
    try {
      await downloadScanExport(scanId, scan, sortedFindings, format);
    } catch (err) {
      handleApiError(err);
    } finally {
      setExporting(false);
    }
  };

  const handleRunNow = async () => {
    if (!scan) return;
    setRunningNow(true);
    try {
      await startScanNow(scanId);
      toast.success('Scan execution started immediately!');
      const updated = await getScanById(scanId);
      setScan(updated);
    } catch (err) {
      handleApiError(err);
    } finally {
      setRunningNow(false);
    }
  };

  const handleDeleteScan = async () => {
    if (!scan) return;
    const confirmMessage = `Are you sure you want to delete scan #${scan.id} for "${scan.target}"? This action cannot be undone.`;
    if (!window.confirm(confirmMessage)) return;

    setDeleting(true);
    try {
      await deleteScan(scan.id);
      toast.success(`Scan #${scan.id} for "${scan.target}" deleted successfully`);
      navigate('/overview');
    } catch (err) {
      handleApiError(err);
      setDeleting(false);
    }
  };

  if (loading) {
    return (
      <div className="p-8 flex items-center gap-3 text-gray-600">
        <RefreshCw className="w-5 h-5 animate-spin text-blue-500" />
        Loading scan details…
      </div>
    );
  }

  if (error || !scan) {
    return <div className="p-8 text-red-600">{error || 'Scan not found'}</div>;
  }

  const statusLower = (scan.status || '').toLowerCase();
  const isScheduled = statusLower === 'scheduled';
  const isQueued = statusLower === 'queued' || statusLower === 'pending';
  const canRunNow = ['scheduled', 'queued', 'pending', 'cancelled', 'failed'].includes(statusLower);
  const isActive = ['scheduled', 'queued', 'pending', 'in_progress', 'running'].includes(statusLower);
  const scheduledTimeDisplay = scan.scheduledAt || scan.estimatedStartTime;

  return (
    <div className="p-8">
      <div className="flex items-start justify-between mb-8">
        <div>
          <div className="flex items-center gap-3 mb-2">
            <h1 className="text-3xl font-semibold text-gray-900">Scan Details</h1>
            {isActive && <RefreshCw className="w-5 h-5 animate-spin text-blue-500" title="Auto-refreshing…" />}
          </div>
          <div className="flex items-center flex-wrap gap-2 text-gray-500">
            <span>Target:</span>
            <strong className="text-gray-800">{scan.target}</strong>
            <button
              type="button"
              onClick={handleDeleteScan}
              disabled={deleting}
              title={`Delete scan for ${scan.target}`}
              className="inline-flex items-center gap-1 px-2 py-0.5 text-xs font-semibold text-red-600 bg-red-50 hover:bg-red-100 border border-red-200 rounded-lg transition-colors cursor-pointer"
            >
              <Trash2 className="w-3.5 h-3.5" />
              <span>Delete</span>
            </button>
            <span>&bull;</span>
            <span>Type: {scan.scanType}</span>
            <span>&bull;</span>
            <span>Status:</span>
            <span className={`px-2 py-0.5 rounded-full text-xs font-medium ${statusColor(scan.status)}`}>{scan.status}</span>
          </div>
        </div>
        <div className="flex items-center gap-3">
          <button
            id="delete-scan-btn"
            type="button"
            onClick={handleDeleteScan}
            disabled={deleting}
            className="flex items-center gap-2 px-4 py-2 rounded-xl bg-red-50 border border-red-200 text-red-600 text-sm font-semibold hover:bg-red-100 transition-all cursor-pointer disabled:opacity-60"
            title={`Delete scan #${scan.id}`}
          >
            {deleting ? <RefreshCw className="w-4 h-4 animate-spin" /> : <Trash2 className="w-4 h-4" />}
            {deleting ? 'Deleting…' : 'Delete Scan'}
          </button>
          {canRunNow && (
            <button
              id="run-scan-now-btn"
              type="button"
              onClick={handleRunNow}
              disabled={runningNow}
              className="flex items-center gap-2 px-4 py-2 rounded-xl bg-gradient-to-r from-emerald-600 to-teal-600 text-white text-sm font-semibold hover:shadow-lg hover:shadow-emerald-500/25 transition-all cursor-pointer disabled:opacity-60"
            >
              {runningNow ? <RefreshCw className="w-4 h-4 animate-spin" /> : <Play className="w-4 h-4 fill-current" />}
              {runningNow ? 'Starting…' : 'Run Scan Now'}
            </button>
          )}
          <div className="relative">
            <button
              id="scan-export-btn"
              type="button"
              onClick={() => setShowExportMenu((v) => !v)}
              disabled={exporting}
              className="flex items-center gap-2 px-4 py-2 rounded-xl bg-gradient-to-r from-blue-500 to-blue-600 text-white text-sm font-semibold hover:shadow-lg hover:shadow-blue-500/25 transition-all cursor-pointer disabled:opacity-60"
            >
              {exporting ? <RefreshCw className="w-4 h-4 animate-spin" /> : <Download className="w-4 h-4" />}
              {exporting ? 'Exporting…' : 'Export Report'}
            </button>
            {showExportMenu && (
              <div className="absolute right-0 mt-2 w-48 bg-white rounded-xl border border-gray-200 shadow-xl z-50 overflow-hidden">
                <button
                  id="export-json-btn"
                  type="button"
                  onClick={() => void handleExport('json')}
                  className="flex items-center gap-3 w-full px-4 py-3 text-sm text-gray-700 hover:bg-blue-50 hover:text-blue-700 transition-colors"
                >
                  <FileText className="w-4 h-4 text-blue-500" /> Export as JSON
                </button>
                <button
                  id="export-csv-btn"
                  type="button"
                  onClick={() => void handleExport('csv')}
                  className="flex items-center gap-3 w-full px-4 py-3 text-sm text-gray-700 hover:bg-green-50 hover:text-green-700 transition-colors border-t border-gray-100"
                >
                  <FileText className="w-4 h-4 text-green-500" /> Export as CSV
                </button>
              </div>
            )}
          </div>
        </div>
      </div>

      {showExportMenu && (
        <div className="fixed inset-0 z-40" onClick={() => setShowExportMenu(false)} />
      )}

      {isQueued && (
        <div className="bg-amber-50 border border-amber-200 rounded-2xl p-4 text-sm text-amber-900 flex items-center justify-between mb-6">
          <div className="flex items-center gap-3">
            <Clock className="w-5 h-5 text-amber-600 shrink-0" />
            <div>
              <p className="font-semibold text-amber-900">Scan Queued</p>
              <p className="text-amber-700 text-xs mt-0.5">
                This scan is waiting in queue. Click below to start scanning immediately whenever you want.
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={handleRunNow}
            disabled={runningNow}
            className="px-4 py-2 rounded-xl bg-amber-600 text-white text-xs font-semibold hover:bg-amber-700 transition-colors cursor-pointer shrink-0 disabled:opacity-60 flex items-center gap-1.5"
          >
            {runningNow ? <RefreshCw className="w-3.5 h-3.5 animate-spin" /> : <Play className="w-3.5 h-3.5 fill-current" />}
            {runningNow ? 'Starting…' : 'Scan Now'}
          </button>
        </div>
      )}

      {isScheduled ? (
        <div className="bg-purple-50 border border-purple-200 rounded-2xl p-4 text-sm text-purple-900 flex items-center justify-between mb-6">
          <div className="flex items-center gap-3">
            <Clock className="w-5 h-5 text-purple-600 shrink-0" />
            <div>
              <p className="font-semibold text-purple-900">Scan Scheduled</p>
              <p className="text-purple-700 text-xs mt-0.5">
                Scheduled for <span className="font-semibold">{formatDateTime(scheduledTimeDisplay)}</span>. You can also start it right now on demand.
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={handleRunNow}
            disabled={runningNow}
            className="px-4 py-2 rounded-xl bg-purple-600 text-white text-xs font-semibold hover:bg-purple-700 transition-colors cursor-pointer shrink-0 disabled:opacity-60 flex items-center gap-1.5"
          >
            {runningNow ? <RefreshCw className="w-3.5 h-3.5 animate-spin" /> : <Play className="w-3.5 h-3.5 fill-current" />}
            {runningNow ? 'Starting…' : 'Run Now'}
          </button>
        </div>
      ) : null}

      <div className="grid grid-cols-1 md:grid-cols-4 gap-4 mb-6">
        <div className="bg-white/80 backdrop-blur-sm rounded-2xl p-5 border border-gray-100 shadow-sm">
          <p className="text-sm text-gray-500">Progress</p>
          <p className="text-2xl font-semibold text-gray-900">{scan.progress}%</p>
          {isActive && (
            <div className="mt-2 h-1.5 bg-gray-100 rounded-full overflow-hidden">
              <div className="h-full bg-blue-500 rounded-full transition-all duration-500" style={{ width: `${scan.progress}%` }} />
            </div>
          )}
        </div>
        <div className="bg-white/80 backdrop-blur-sm rounded-2xl p-5 border border-gray-100 shadow-sm">
          <p className="text-sm text-gray-500">Total Findings</p>
          <p className="text-2xl font-semibold text-gray-900">{scan.findings.total}</p>
        </div>
        <div className="bg-white/80 backdrop-blur-sm rounded-2xl p-5 border border-gray-100 shadow-sm">
          <p className="text-sm text-gray-500">Duration</p>
          <p className="text-2xl font-semibold text-gray-900">{durationLabel}</p>
        </div>
        <div className="bg-white/80 backdrop-blur-sm rounded-2xl p-5 border border-gray-100 shadow-sm">
          <p className="text-sm text-gray-500">{isScheduled ? 'Scheduled For' : 'Started'}</p>
          <p className="text-lg font-semibold text-gray-900 truncate">
            {isScheduled ? formatDateTime(scheduledTimeDisplay) : (scan.startedAt ? formatDateTime(scan.startedAt) : '—')}
          </p>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6 mb-6">
        <div className="bg-white/80 backdrop-blur-sm rounded-3xl shadow-lg p-6 border border-gray-100">
          <h3 className="text-lg font-semibold text-gray-900 mb-4">Target Information</h3>
          <div className="space-y-3 text-sm text-gray-700">
            <div className="flex items-center gap-2">
              <Shield className="w-4 h-4 text-blue-500" />
              Scan ID: <span className="font-mono text-xs">{scan.id}</span>
            </div>
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2">
                <Globe className="w-4 h-4 text-blue-500" />
                Target: <span className="font-semibold text-gray-900">{scan.target}</span>
              </div>
              <button
                type="button"
                onClick={handleDeleteScan}
                disabled={deleting}
                title={`Delete scan for ${scan.target}`}
                className="inline-flex items-center gap-1 px-2.5 py-1 text-xs font-medium text-red-600 bg-red-50 hover:bg-red-100 border border-red-200 rounded-lg transition-colors cursor-pointer"
              >
                <Trash2 className="w-3.5 h-3.5" />
                <span>Delete</span>
              </button>
            </div>
            {isScheduled ? (
              <div className="flex items-center gap-2 text-purple-700">
                <Clock className="w-4 h-4 text-purple-600" />
                Scheduled Start: {formatDateTime(scheduledTimeDisplay)}
              </div>
            ) : null}
            <div className="flex items-center gap-2">
              <Clock className="w-4 h-4 text-gray-400" />
              Started: {scan.startedAt ? formatDateTime(scan.startedAt) : '—'}
            </div>
            <div className="flex items-center gap-2">
              <Clock className="w-4 h-4 text-gray-400" />
              Completed: {scan.completedAt ? formatDateTime(scan.completedAt) : '—'}
            </div>
          </div>
        </div>

        <div className="bg-white/80 backdrop-blur-sm rounded-3xl shadow-lg p-6 border border-gray-100">
          <h3 className="text-lg font-semibold text-gray-900 mb-4">Findings Breakdown</h3>
          <div className="space-y-2 text-sm text-gray-700">
            <div className="flex items-center justify-between p-3 rounded-xl bg-gray-50">
              <span className="font-medium text-red-700">Critical</span>
              <span className="font-semibold">{scan.findings.critical}</span>
            </div>
            <div className="flex items-center justify-between p-3 rounded-xl bg-gray-50">
              <span className="font-medium text-orange-700">High</span>
              <span className="font-semibold">{scan.findings.high}</span>
            </div>
            <div className="flex items-center justify-between p-3 rounded-xl bg-gray-50">
              <span className="font-medium text-yellow-700">Medium</span>
              <span className="font-semibold">{scan.findings.medium}</span>
            </div>
            <div className="flex items-center justify-between p-3 rounded-xl bg-gray-50">
              <span className="font-medium text-green-700">Low</span>
              <span className="font-semibold">{scan.findings.low}</span>
            </div>
          </div>
        </div>
      </div>

      {scan.status === 'failed' ? (
        <div className="bg-red-50 border border-red-200 rounded-2xl p-4 text-sm text-red-700 flex items-center gap-2">
          <AlertTriangle className="w-4 h-4" />
          Scan execution failed. Check backend logs for details.
        </div>
      ) : null}

      <div className="bg-white/80 backdrop-blur-sm rounded-3xl shadow-lg p-6 border border-gray-100 mt-6">
        <div className="flex items-center justify-between mb-4">
          <h3 className="text-lg font-semibold text-gray-900">Findings</h3>
          <div className="text-sm text-gray-500">{findingsLoading ? 'Loading…' : `${findings.length} items`}</div>
        </div>

        {findingsError ? <div className="text-sm text-red-600 mb-3">{findingsError}</div> : null}
        {!findingsLoading && sortedFindings.length === 0 ? (
          <div className="text-sm text-gray-600 py-8 text-center">
            {isScheduled ? 'Scan has not run yet. Findings will appear once execution begins.'
              : isActive ? 'Scan is in progress. Findings will appear as modules complete.'
              : 'No findings reported for this scan.'}
          </div>
        ) : null}

        {findings.length ? (
          <div className="overflow-auto">
            <table className="min-w-full text-sm">
              <thead>
                <tr className="text-left text-gray-600 border-b border-gray-200">
                  <th className="py-3 pr-4 font-medium">Severity</th>
                  <th className="py-3 pr-4 font-medium">Title</th>
                  <th className="py-3 pr-4 font-medium">Asset Name</th>
                  <th className="py-3 pr-4 font-medium">Description</th>
                  <th className="py-3 pr-4 font-medium">Status</th>
                  <th className="py-3 pr-4 font-medium">Discovered At</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-gray-100">
                {findings.map((finding) => (
                  <tr key={finding.id} className="text-gray-800">
                    <td className="py-3 pr-4 align-top">
                      <span className={`px-2 py-0.5 rounded-full text-xs font-medium ${severityBadge(finding.severity)}`}>
                        {finding.severity}
                      </span>
                    </td>
                    <td className="py-3 pr-4 align-top font-medium text-gray-900">{finding.title}</td>
                    <td className="py-3 pr-4 align-top">{finding.asset?.name || '—'}</td>
                    <td className="py-3 pr-4 align-top text-gray-700">{finding.description}</td>
                    <td className="py-3 pr-4 align-top">
                      {finding.status?.toLowerCase() === 'potential' ? (
                        <span className="px-2 py-0.5 rounded-full text-xs font-medium bg-amber-100 text-amber-800">
                          potential
                        </span>
                      ) : (
                        finding.status
                      )}
                    </td>
                    <td className="py-3 pr-4 align-top whitespace-nowrap">
                      {finding.discoveredAt ? formatDateTime(finding.discoveredAt) : '—'}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : null}
      </div>
    </div>
  );
}
