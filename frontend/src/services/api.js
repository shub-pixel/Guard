import axios from 'axios';

const API_BASE_URL = (import.meta.env.VITE_API_BASE_URL || '').trim().replace(/\/+$/, '');
const API_KEY_STORAGE = 'phishguard_analyst_api_key';
let inMemoryApiKey = '';

export function getStoredApiKey() {
  if (inMemoryApiKey) return inMemoryApiKey;
  try {
    return sessionStorage.getItem(API_KEY_STORAGE) || '';
  } catch {
    return '';
  }
}

export function setStoredApiKey(key) {
  const cleaned = (key || '').trim();
  inMemoryApiKey = cleaned;
  try {
    if (cleaned) {
      sessionStorage.setItem(API_KEY_STORAGE, cleaned);
    } else {
      sessionStorage.removeItem(API_KEY_STORAGE);
    }
  } catch {
    // Ignore storage unavailability
  }
}

export function clearStoredApiKey() {
  inMemoryApiKey = '';
  try {
    sessionStorage.removeItem(API_KEY_STORAGE);
  } catch {
    // Ignore storage unavailability
  }
}

const apiClient = axios.create({
  baseURL: API_BASE_URL,
  timeout: 60000,
  headers: {
    'Content-Type': 'application/json',
    Accept: 'application/json',
  },
});

apiClient.interceptors.request.use((config) => {
  const apiKey = getStoredApiKey();
  if (apiKey) {
    config.headers['X-API-Key'] = apiKey;
  }
  return config;
});

export function validateUrlInput(rawUrl) {
  if (typeof rawUrl !== 'string' || !rawUrl.trim()) {
    return { valid: false, error: 'Please enter a URL to analyze.' };
  }

  const trimmed = rawUrl.trim();
  if (trimmed.length > 2048) {
    return { valid: false, error: 'URL must not exceed 2,048 characters.' };
  }

  if (/\s/.test(trimmed)) {
    return { valid: false, error: 'URL cannot contain spaces.' };
  }

  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    return {
      valid: false,
      error: 'Enter a valid URL starting with http:// or https:// (e.g., https://example.com).',
    };
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return { valid: false, error: 'Only http:// and https:// URLs are supported.' };
  }

  if (!parsed.hostname) {
    return { valid: false, error: 'URL must include a valid hostname.' };
  }

  return { valid: true, error: null, normalizedUrl: trimmed };
}

export function isAuthError(err) {
  return err?.response?.status === 401;
}

export function extractApiError(err) {
  if (err?.response?.data?.detail) {
    const detail = err.response.data.detail;
    if (typeof detail === 'string') return detail;
    if (Array.isArray(detail) && detail[0]?.msg) return detail[0].msg;
  }
  const status = err?.response?.status;
  if (status === 404 || status === 405) {
    return `Backend endpoint not found (HTTP ${status}). Verify VITE_API_BASE_URL points to your Render backend and redeploy Vercel.`;
  }
  if (status === 502 || status === 503 || status === 504) {
    return `Backend server is starting up or unavailable (HTTP ${status}). Wait 30 seconds and try again.`;
  }
  if (err?.code === 'ECONNABORTED') {
    return 'Request timed out while waiting for the backend server to wake up. Please try again.';
  }
  if (err?.code === 'ERR_NETWORK') {
    return 'Unable to reach the PhishGuard backend API. Check that the backend is running and CORS allows this site.';
  }
  return status
    ? `Request failed with HTTP ${status}.`
    : 'An unexpected error occurred while processing your request.';
}

export async function verifyApiKey(apiKey) {
  const { data } = await apiClient.post('/api/auth/verify', { api_key: apiKey });
  return data;
}

export async function scanUrl(url, lang = 'en') {
  const { data } = await apiClient.post('/api/scan', { url, lang });
  return data;
}

export async function scanMessage(text, lang = 'en') {
  const { data } = await apiClient.post('/api/scan/message', { text, lang });
  return data;
}

export async function scanQrPayload(payload, lang = 'en') {
  const { data } = await apiClient.post('/api/scan/qr', { payload, lang });
  return data;
}

export async function lookupVirusTotal(url, consent = true) {
  const { data } = await apiClient.post('/api/scan/virustotal', { url, consent });
  return data;
}

export async function fetchHistory({ search = '', riskLevel = 'ALL', sort = 'newest', limit = 100, offset = 0 } = {}) {
  const params = { sort, limit, offset };
  if (search.trim()) params.search = search.trim();
  if (riskLevel && riskLevel !== 'ALL') params.risk_level = riskLevel;

  const { data } = await apiClient.get('/api/history', { params });
  return data;
}

export async function fetchReportById(scanId) {
  const { data } = await apiClient.get(`/api/history/${scanId}`);
  return data;
}

export async function deleteHistoryRecord(scanId) {
  const { data } = await apiClient.delete(`/api/history/${scanId}`);
  return data;
}

export async function fetchDashboardStats() {
  const { data } = await apiClient.get('/api/dashboard/stats');
  return data;
}

export async function fetchHealth() {
  const { data } = await apiClient.get('/api/health');
  return data;
}
