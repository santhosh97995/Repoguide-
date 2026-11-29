import axios from 'axios';

const api = axios.create({
  baseURL: '/api',
  timeout: 60000,
});

export const getDashboard = () => api.get('/dashboard').then((r) => r.data);
export const getHistory = () => api.get('/history').then((r) => r.data);
export const deleteScan = (id) => api.delete(`/history/${id}`).then((r) => r.data);
export const compareScans = (a, b) => api.get('/history/compare', { params: { scan_a: a, scan_b: b } }).then((r) => r.data);

export const startGithubScan = (payload) => api.post('/scans/github', payload).then((r) => r.data);
export const startLocalScan = (payload) => api.post('/scans/local', payload).then((r) => r.data);
export const startDemoScan = () => api.post('/scans/demo').then((r) => r.data);
export const startZipScan = (formData) => api.post('/scans/upload', formData).then((r) => r.data);

export const getScanStatus = (id) => api.get(`/scans/${id}/status`).then((r) => r.data);
export const getScanResults = (id) => api.get(`/scans/${id}/results`).then((r) => r.data);
export const cancelScan = (id) => api.post(`/scans/${id}/cancel`).then((r) => r.data);

export const getFindings = (params) => api.get('/findings', { params }).then((r) => r.data);
export const updateFindingStatus = (id, status) => api.patch(`/findings/${id}/status`, { status }).then((r) => r.data);

export const getSettings = () => api.get('/settings').then((r) => r.data);
export const updateSetting = (setting_name, setting_value) => api.put('/settings', { setting_name, setting_value }).then((r) => r.data);

export default api;
