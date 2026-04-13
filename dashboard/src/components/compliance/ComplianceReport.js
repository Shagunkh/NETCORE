// frontend/src/components/compliance/ComplianceReport.js
import React, { useState, useEffect } from 'react';
import {
  Paper,
  Typography,
  Box,
  Button,
  Grid,
  Card,
  CardContent,
  Chip,
  Alert,
  LinearProgress,
  Select,
  MenuItem,
  FormControl,
  InputLabel
} from '@mui/material';
import {
  Download as DownloadIcon,
  Refresh as RefreshIcon
} from '@mui/icons-material';
import axios from 'axios';

const API_BASE = 'http://localhost:8000/api';

const ComplianceReport = () => {
  const [loading, setLoading] = useState(false);
  const [report, setReport] = useState(null);
  const [format, setFormat] = useState('json');
  const [status, setStatus] = useState(null);
  const [statistics, setStatistics] = useState(null);
  const [audit, setAudit] = useState(null);

  // Load current compliance data
  const loadData = async () => {
    setLoading(true);
    try {
      const [statusRes, statsRes, auditRes] = await Promise.all([
        axios.get(`${API_BASE}/compliance/status`),
        axios.get(`${API_BASE}/compliance/statistics`),
        axios.get(`${API_BASE}/compliance/audit`)
      ]);
      
      setStatus(statusRes.data);
      setStatistics(statsRes.data);
      setAudit(auditRes.data);
      
      // Build report from actual data
      buildReport(statusRes.data, statsRes.data, auditRes.data);
    } catch (error) {
      console.error('Failed to load compliance data:', error);
    } finally {
      setLoading(false);
    }
  };

  const buildReport = (statusData, statsData, auditData) => {
    const reportData = {
      report_id: `COMP-${Date.now()}`,
      generated_at: new Date().toISOString(),
      time_range: {
        start: new Date(Date.now() - 30 * 24 * 60 * 60 * 1000).toISOString(),
        end: new Date().toISOString(),
        days: 30
      },
      summary: {
        total_violations: statusData?.total_violations || 0,
        overall_score: statusData?.overall_score || 100,
        blockchain_blocks: auditData?.total_blocks || 0,
        blockchain_verified: auditData?.blockchain_verified || false,
        critical_violations: statsData?.by_severity?.CRITICAL || 0,
        high_violations: statsData?.by_severity?.HIGH || 0,
        medium_violations: statsData?.by_severity?.MEDIUM || 0,
        low_violations: statsData?.by_severity?.LOW || 0
      },
      frameworks: statusData?.frameworks || {},
      recent_violations: statsData?.recent_violations || [],
      blockchain_integrity: {
        valid: auditData?.blockchain_verified || false,
        total_blocks: auditData?.total_blocks || 0,
        integrity: auditData?.integrity || 'UNKNOWN'
      },
      compliance_status: statusData?.overall_score === 100 ? 'COMPLIANT' : 'NON_COMPLIANT'
    };
    
    setReport(reportData);
  };

  useEffect(() => {
    loadData();
  }, []);

  const downloadReport = () => {
    if (!report) return;
    
    if (format === 'json') {
      const dataStr = JSON.stringify(report, null, 2);
      const blob = new Blob([dataStr], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `compliance_report_${new Date().toISOString().split('T')[0]}.json`;
      a.click();
      URL.revokeObjectURL(url);
    } else if (format === 'csv') {
      // Generate CSV from report data
      const headers = ['Metric', 'Value'];
      const rows = [
        ['Report ID', report.report_id],
        ['Generated At', report.generated_at],
        ['Total Violations', report.summary.total_violations],
        ['Overall Compliance Score', `${report.summary.overall_score}%`],
        ['Blockchain Blocks', report.summary.blockchain_blocks],
        ['Blockchain Verified', report.summary.blockchain_verified ? 'YES' : 'NO'],
        ['Critical Violations', report.summary.critical_violations],
        ['High Violations', report.summary.high_violations],
        ['Medium Violations', report.summary.medium_violations],
        ['Low Violations', report.summary.low_violations],
        ['Compliance Status', report.compliance_status],
        ['PCI-DSS Violations', report.frameworks?.pci_dss?.violations || 0],
        ['PCI-DSS Score', `${report.frameworks?.pci_dss?.score || 100}%`],
        ['GDPR Violations', report.frameworks?.gdpr?.violations || 0],
        ['GDPR Score', `${report.frameworks?.gdpr?.score || 100}%`],
        ['HIPAA Violations', report.frameworks?.hipaa?.violations || 0],
        ['HIPAA Score', `${report.frameworks?.hipaa?.score || 100}%`],
        ['ISO 27001 Violations', report.frameworks?.iso27001?.violations || 0],
        ['ISO 27001 Score', `${report.frameworks?.iso27001?.score || 100}%`]
      ];
      
      const csvContent = [headers, ...rows].map(row => row.join(',')).join('\n');
      const blob = new Blob([csvContent], { type: 'text/csv' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `compliance_report_${new Date().toISOString().split('T')[0]}.csv`;
      a.click();
      URL.revokeObjectURL(url);
    }
  };

  const refreshReport = () => {
    loadData();
  };

  const getStatusColor = (status) => {
    if (status === 'COMPLIANT') return '#4caf50';
    if (status === 'NON_COMPLIANT') return '#ff1744';
    return '#ff9100';
  };

  return (
    <Paper sx={{ p: 2 }}>
      <Box display="flex" justifyContent="space-between" alignItems="center" mb={2} flexWrap="wrap" gap={1}>
        <Typography variant="h6">Compliance Report</Typography>
        <Box display="flex" gap={1} flexWrap="wrap">
          <FormControl size="small" sx={{ minWidth: 100 }}>
            <InputLabel>Format</InputLabel>
            <Select value={format} onChange={(e) => setFormat(e.target.value)} label="Format">
              <MenuItem value="json">JSON</MenuItem>
              <MenuItem value="csv">CSV</MenuItem>
            </Select>
          </FormControl>
          <Button 
            variant="contained" 
            onClick={refreshReport} 
            disabled={loading}
            startIcon={<RefreshIcon />}
          >
            Refresh
          </Button>
          {report && (
            <Button 
              variant="outlined" 
              onClick={downloadReport}
              startIcon={<DownloadIcon />}
              disabled={loading}
            >
              Download {format.toUpperCase()}
            </Button>
          )}
        </Box>
      </Box>

      {loading && <LinearProgress sx={{ mb: 2 }} />}

      {report && (
        <Box>
          {/* Report Header */}
          <Alert severity={report.compliance_status === 'COMPLIANT' ? 'success' : 'error'} sx={{ mb: 2 }}>
            <strong>Report ID:</strong> {report.report_id}<br />
            <strong>Generated:</strong> {new Date(report.generated_at).toLocaleString()}<br />
            <strong>Compliance Status:</strong> {report.compliance_status}<br />
            <strong>Overall Score:</strong> {report.summary.overall_score}%
          </Alert>

          {/* Summary Cards */}
          <Grid container spacing={2} sx={{ mb: 2 }}>
            <Grid item xs={12} sm={6} md={3}>
              <Card sx={{ background: '#1a1f1f', borderLeft: '4px solid #ff1744' }}>
                <CardContent>
                  <Typography color="text.secondary" gutterBottom>Total Violations</Typography>
                  <Typography variant="h4" sx={{ color: '#ff1744' }}>
                    {report.summary.total_violations}
                  </Typography>
                </CardContent>
              </Card>
            </Grid>
            <Grid item xs={12} sm={6} md={3}>
              <Card sx={{ background: '#1a1f1f', borderLeft: '4px solid #00e5ff' }}>
                <CardContent>
                  <Typography color="text.secondary" gutterBottom>Blockchain Blocks</Typography>
                  <Typography variant="h4" sx={{ color: '#00e5ff' }}>
                    {report.summary.blockchain_blocks}
                  </Typography>
                </CardContent>
              </Card>
            </Grid>
            <Grid item xs={12} sm={6} md={3}>
              <Card sx={{ background: '#1a1f1f', borderLeft: '4px solid #4caf50' }}>
                <CardContent>
                  <Typography color="text.secondary" gutterBottom>Blockchain Verified</Typography>
                  <Typography variant="h4" sx={{ color: report.summary.blockchain_verified ? '#4caf50' : '#ff1744' }}>
                    {report.summary.blockchain_verified ? '✅ YES' : '❌ NO'}
                  </Typography>
                </CardContent>
              </Card>
            </Grid>
            <Grid item xs={12} sm={6} md={3}>
              <Card sx={{ background: '#1a1f1f', borderLeft: '4px solid #ff9100' }}>
                <CardContent>
                  <Typography color="text.secondary" gutterBottom>Compliance Score</Typography>
                  <Typography variant="h4" sx={{ color: '#ff9100' }}>
                    {report.summary.overall_score}%
                  </Typography>
                </CardContent>
              </Card>
            </Grid>
          </Grid>

          {/* Framework Status */}
          <Paper sx={{ p: 2, mb: 2 }}>
            <Typography variant="subtitle1" gutterBottom>Framework Compliance</Typography>
            <Grid container spacing={1}>
              {Object.entries(report.frameworks).map(([fw, data]) => (
                <Grid item xs={12} sm={6} key={fw}>
                  <Box display="flex" justifyContent="space-between" alignItems="center">
                    <Typography variant="body2">{fw.toUpperCase()}</Typography>
                    <Box display="flex" gap={1} alignItems="center">
                      <Chip 
                        label={`${data.violations} violations`} 
                        size="small" 
                        sx={{ background: data.violations > 0 ? '#ff1744' : '#4caf50', color: '#fff' }}
                      />
                      <Typography variant="body2" sx={{ color: '#ff9100' }}>
                        Score: {data.score}%
                      </Typography>
                    </Box>
                  </Box>
                  <LinearProgress 
                    variant="determinate" 
                    value={data.score} 
                    sx={{ mt: 0.5, height: 4, borderRadius: 2 }}
                  />
                </Grid>
              ))}
            </Grid>
          </Paper>

          {/* Recent Violations */}
          {report.recent_violations.length > 0 && (
            <Paper sx={{ p: 2, mb: 2 }}>
              <Typography variant="subtitle1" gutterBottom>Recent Violations</Typography>
              <Box sx={{ maxHeight: 200, overflow: 'auto' }}>
                {report.recent_violations.slice(0, 10).map((v, idx) => (
                  <Alert 
                    key={idx} 
                    severity={v.severity === 'CRITICAL' ? 'error' : v.severity === 'HIGH' ? 'warning' : 'info'}
                    sx={{ mb: 1, '&:last-child': { mb: 0 } }}
                  >
                    <strong>{v.framework}:</strong> {v.description}
                  </Alert>
                ))}
              </Box>
            </Paper>
          )}

          {/* Blockchain Integrity */}
          <Paper sx={{ p: 2 }}>
            <Typography variant="subtitle1" gutterBottom>Blockchain Integrity</Typography>
            <Alert severity={report.blockchain_integrity.valid ? 'success' : 'error'}>
              {report.blockchain_integrity.valid 
                ? `✅ Blockchain verified - ${report.blockchain_integrity.total_blocks} blocks are cryptographically secure` 
                : `❌ Blockchain integrity compromised!`}
            </Alert>
          </Paper>
        </Box>
      )}

      {!report && !loading && (
        <Alert severity="info">
          Loading compliance report data...
        </Alert>
      )}
    </Paper>
  );
};

export default ComplianceReport;