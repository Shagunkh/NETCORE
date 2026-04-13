import axios from 'axios';

const API_BASE_URL = 'http://localhost:8000/api';

const api = axios.create({
  baseURL: API_BASE_URL,
  timeout: 10000,
});

// ========== ALERT ENDPOINTS ==========
export const getRecentAlerts = (limit = 20) => 
  api.get(`/alerts/recent?limit=${limit}`);

export const getAlertHistory = (hours = 24) => 
  api.get(`/alerts/history?hours=${hours}`);

// ========== FLOW ENDPOINTS ==========
export const getFlowSummary = () => 
  api.get('/flows/summary');

// ========== SYSTEM ENDPOINTS ==========
export const getSystemStatus = () => 
  api.get('/system/status');

// ========== IP ENDPOINTS ==========
export const getTopIPs = (limit = 10) => 
  api.get(`/top/ips?limit=${limit}`);

export const getBlockedIPs = () => 
  api.get('/blocked-ips');

export const unblockIP = (ip) => 
  api.post(`/unblock-ip/${ip}`);

// ========== PROTOCOL ENDPOINTS ==========
export const getProtocolDistribution = () => 
  api.get('/protocol/distribution');

// ========== THREAT ENDPOINTS ==========
export const getThreatTrends = (days = 7) => 
  api.get(`/threat/trends?days=${days}`);

// ========== DEEP LEARNING ENDPOINTS ==========
export const getDeepLearningStats = () => 
  api.get('/deep/stats');

// ========== THREAT INTELLIGENCE ENDPOINTS ==========
export const getThreatIntelSummary = () => 
  api.get('/threat-intel/summary');

export const checkIPThreat = (ip) => 
  api.get(`/threat-intel/check/${ip}`);

export const getEnrichedIPs = (limit = 20) => 
  api.get(`/threat-intel/enrichedi?limit=${limit}`);

// ========== SIEM ENDPOINTS ==========
export const getSIEMStatistics = () => 
  api.get('/siem/statistics');

export const searchSIEM = (query, timeRange = '24h') => 
  api.get(`/siem/search?query=${query}&time_range=${timeRange}`);

// ========== GEO MAPPING ENDPOINTS ==========
export const getAttackMap = () => 
  api.get('/geo/attack-map');

export const getCountryStats = () => 
  api.get('/geo/country-stats');

export const locateIP = (ip) => 
  api.get(`/geo/locate/${ip}`);

// ========== INCIDENT RESPONSE ENDPOINTS ==========
export const getIncidentSummary = () => 
  api.get('/incidents/summary');

export const getRecentIncidents = (limit = 20) => 
  api.get(`/incidents/recent?limit=${limit}`);

export const getRecentBlockEvents = (limit = 20) => 
  api.get(`/block-events/recent?limit=${limit}`);

// ========== REPORT ENDPOINTS ==========
export const generateDailyReport = (format = 'csv') => 
  api.get(`/reports/daily?format=${format}`, {
    responseType: 'blob'
  });

// ========== PHASE 1: ZERO-TRUST & DLP ENDPOINTS ==========
export const getPhase1Status = () => 
  api.get('/phase1/status');

export const getQuarantinedDevices = () => 
  api.get('/phase1/quarantined');

export const getTrustStatus = (ip) => 
  api.get(`/phase1/trust/${ip}`);

export const unquarantineDevice = (ip) => 
  api.post(`/phase1/unquarantine/${ip}`);

export const getDLPBlocks = (limit = 50) => 
  api.get(`/phase1/dlp-blocks?limit=${limit}`);

export const getActiveChannels = () => 
  api.get('/phase1/active-channels');

export const getZeroTrustStats = () => 
  api.get('/phase1/zero-trust-stats');

// ========== MITRE ATT&CK ENDPOINTS ==========
export const getMITREMatrix = () => 
  api.get('/mitre/matrix');

export const getMITRETechniques = (limit = 20) => 
  api.get(`/mitre/techniques?limit=${limit}`);

export const getMITRESummary = () => 
  api.get('/mitre/summary');

export const getMITRECampaigns = () => 
  api.get('/mitre/campaigns');

export const trackAttacker = (ip) => 
  api.get(`/mitre/track/${ip}`);

// ========== UEBA (User & Entity Behavior Analytics) ENDPOINTS ==========
export const getUEBAHighRiskUsers = (limit = 20) => 
  api.get(`/ueba/users/risk?limit=${limit}`);

export const getUEBAStatistics = () => 
  api.get('/ueba/statistics');

export const getUEBAAlerts = (limit = 50) => 
  api.get(`/ueba/alerts?limit=${limit}`);

export const getUserRiskProfile = (userId) => 
  api.get(`/ueba/user/${userId}/risk`);

export const getUserBaseline = (userId) => 
  api.get(`/ueba/user/${userId}/baseline`);

export const buildUserBaseline = (userId) => 
  api.post(`/ueba/user/${userId}/baseline/build`);

// ========== COMPLIANCE & AUDIT ENDPOINTS ==========

// Compliance Audit
export const getComplianceAudit = () => 
  api.get('/compliance/audit');

export const getComplianceStatus = () => 
  api.get('/compliance/status');

export const getComplianceStatistics = () => 
  api.get('/compliance/statistics');

// Framework-specific
export const getPCIDSSStatus = () => 
  api.get('/compliance/pci-dss');

export const getPCIDSSViolations = (severity = null, limit = 50) => 
  api.get(`/compliance/pci-dss/violations?severity=${severity || ''}&limit=${limit}`);

export const getGDPRStatus = () => 
  api.get('/compliance/gdpr');

export const getHIPAAStatus = () => 
  api.get('/compliance/hipaa');

export const getISO27001Status = () => 
  api.get('/compliance/iso27001');

// Critical Assets
export const getCriticalAssets = () => 
  api.get('/compliance/critical-assets');

export const addCriticalAsset = (ip, assetType, name = null) => 
  api.post('/compliance/critical-assets', { ip, asset_type: assetType, name });

export const updateCriticalAsset = (ip, name = null, metadata = null) => 
  api.put(`/compliance/critical-assets/${ip}`, { name, metadata });

export const deleteCriticalAsset = (ip, assetType = null) => 
  api.delete(`/compliance/critical-assets/${ip}${assetType ? `?asset_type=${assetType}` : ''}`);

export const getCriticalAsset = (ip) => 
  api.get(`/compliance/critical-assets/${ip}`);

export const autoDiscoverAssets = () => 
  api.get('/compliance/auto-discover');

// Blockchain Audit
export const verifyBlockchain = () => 
  api.get('/compliance/blockchain/verify');

export const getBlockchainEvents = (eventType = null, limit = 100, startTime = null, endTime = null) => {
  let url = `/compliance/blockchain/events?limit=${limit}`;
  if (eventType) url += `&event_type=${eventType}`;
  if (startTime) url += `&start_time=${startTime}`;
  if (endTime) url += `&end_time=${endTime}`;
  return api.get(url);
};

export const getBlockchainBlocks = (limit = 50) => 
  api.get(`/compliance/blockchain/blocks?limit=${limit}`);

export const getBlockchainBlock = (index) => 
  api.get(`/compliance/blockchain/blocks/${index}`);

export const getBlockchainStats = () => 
  api.get('/compliance/blockchain/stats');

export const getBlockchainHealth = () => 
  api.get('/compliance/blockchain/health');

export const getForensicData = (ip, hours = 24) => 
  api.get(`/compliance/blockchain/forensics/${ip}?hours=${hours}`);

export const exportBlockchain = (format = 'json') => 
  api.get(`/compliance/blockchain/export?format=${format}`, {
    responseType: format === 'csv' ? 'blob' : 'json'
  });

export const recordAuditEvent = (eventType, data) => 
  api.post('/compliance/blockchain/record', { event_type: eventType, data });

// Reports
export const getLatestReport = () => 
  api.get('/compliance/reports/latest');

export const getReportHistory = (limit = 10) => 
  api.get(`/compliance/reports/history?limit=${limit}`);

export const generateAuditReport = (days = 30) => 
  api.get(`/compliance/reports/audit?days=${days}`);

// Search
export const searchAuditEvents = (query, limit = 100) => 
  api.get(`/compliance/search/events?query=${query}&limit=${limit}`);

export const searchByIP = (ip, hours = 24) => 
  api.get(`/compliance/search/ip/${ip}?hours=${hours}`);

// Health & Reset
export const getComplianceHealth = () => 
  api.get('/compliance/health');

export const resetComplianceData = () => 
  api.post('/compliance/reset');

// ========== CRYPTOGRAPHIC MONITORING ENDPOINTS ==========
export const getCryptoStats = () => 
  api.get('/crypto/stats');

export const clearCryptoStats = () => 
  api.post('/crypto/clear');

export default api;