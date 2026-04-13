import React, { useState, useEffect } from 'react';
import {
  Paper,
  Typography,
  Box,
  Grid,
  Chip,
  IconButton,
  Tooltip,
  CircularProgress,
  List,
  ListItem,
  ListItemText,
  ListItemIcon,
  Table,
  TableBody,
  TableCell,
  TableContainer,
  TableHead,
  TableRow,
  alpha,
  useTheme,
  Button,
  Divider,
  Alert,
  Avatar
} from '@mui/material';
import {
  Security as SecurityIcon,
  Https as HttpsIcon,
  GppMaybe as WarningIcon,
  CheckCircle as SafeIcon,
  Refresh as RefreshIcon,
  Lock as LockIcon,
  EnhancedEncryption as EncryptionIcon,
  VpnKey as KeyIcon,
  Flag as FlagIcon,
  Error as ErrorIcon,
  Handshake as HandshakeIcon,
  DeleteOutline as ClearIcon,
  Info as InfoIcon
} from '@mui/icons-material';
import {
  PieChart,
  Pie,
  Cell,
  ResponsiveContainer,
  BarChart,
  Bar,
  XAxis,
  YAxis,
  Tooltip as RechartsTooltip,
  Legend
} from 'recharts';
import { getCryptoStats, clearCryptoStats } from '../services/api';

const CryptoMonitor = () => {
  const theme = useTheme();
  const [loading, setLoading] = useState(true);
  const [stats, setStats] = useState({
    versions: {},
    ciphers: {},
    alerts: [],
    total_audited: 0,
    total_violations: 0
  });
  const [error, setError] = useState(null);

  useEffect(() => {
    fetchStats();
    const interval = setInterval(fetchStats, 5000);
    return () => clearInterval(interval);
  }, []);

  const fetchStats = async () => {
    try {
      const response = await getCryptoStats();
      setStats(response.data);
      setError(null);
    } catch (err) {
      console.error('Failed to fetch crypto stats:', err);
      setError('Communication error with backend audit engine');
    } finally {
      setLoading(false);
    }
  };

  const handleClear = async () => {
    if (window.confirm('Clear all cryptographic audit history?')) {
      try {
        await clearCryptoStats();
        fetchStats();
      } catch (err) {
        console.error('Failed to clear stats');
      }
    }
  };

  // Process data for charts
  const versionData = Object.entries(stats.versions).map(([name, value]) => ({ name, value }));
  const cipherData = Object.entries(stats.ciphers)
    .map(([name, value]) => ({ name: name.replace('TLS_', ''), value }))
    .sort((a, b) => b.value - a.value)
    .slice(0, 5);

  const COLORS = ['#00e5ff', '#00b2cc', '#ff9100', '#ff1744', '#7c4dff'];

  const getSeverityColor = (severity) => {
    switch (severity) {
      case 'CRITICAL': return '#ff1744';
      case 'HIGH': return '#ff5252';
      case 'MEDIUM': return '#ff9100';
      case 'LOW': return '#00e5ff';
      default: return '#757575';
    }
  };

  return (
    <Box>
      {/* Header Area */}
      <Box display="flex" justifyContent="space-between" alignItems="center" mb={3}>
        <Box>
          <Box display="flex" alignItems="center" gap={1.5} mb={0.5}>
            <Box sx={{ 
              width: 40, height: 40, borderRadius: '10px', 
              background: 'linear-gradient(135deg, #00e5ff 0%, #7c4dff 100%)',
              display: 'flex', alignItems: 'center', justifyContent: 'center'
            }}>
              <EncryptionIcon sx={{ color: '#000' }} />
            </Box>
            <Box>
              <Typography variant="h5" sx={{ fontWeight: 800, letterSpacing: '0.5px' }}>
                CRYPTOGRAPHIC INTEGRITY MONITOR
              </Typography>
              <Typography variant="caption" sx={{ color: 'rgba(255,255,255,0.4)', display: 'flex', alignItems: 'center', gap: 0.5 }}>
                <HttpsIcon sx={{ fontSize: 12 }} /> 
                REAL-TIME TLS HANDSHAKE INSPECTION & CIPHER AUDIT
              </Typography>
            </Box>
          </Box>
        </Box>
        <Box display="flex" gap={1}>
          <Button 
            startIcon={<ClearIcon />} 
            onClick={handleClear}
            size="small"
            sx={{ color: 'rgba(255,255,255,0.4)', '&:hover': { color: '#ff1744' } }}
          >
            RESET AUDIT
          </Button>
          <IconButton onClick={fetchStats} sx={{ bgcolor: 'rgba(255,255,255,0.03)' }}>
            <RefreshIcon fontSize="small" sx={{ color: 'rgba(255,255,255,0.6)' }} />
          </IconButton>
        </Box>
      </Box>

      {error && <Alert severity="error" sx={{ mb: 3 }}>{error}</Alert>}

      <Grid container spacing={3}>
        {/* Quick Stats Summary */}
        <Grid item xs={12} md={3}>
          <Paper sx={{ p: 3, textAlign: 'center', position: 'relative', overflow: 'hidden' }}>
             <Typography variant="caption" sx={{ opacity: 0.5, fontWeight: 700 }}>CERTIFICATES AUDITED</Typography>
             <Typography variant="h3" sx={{ fontWeight: 900, my: 1, color: '#00e5ff' }}>{stats.total_audited}</Typography>
             <Box sx={{ position: 'absolute', right: -10, top: -10, opacity: 0.05 }}>
                <SafeIcon sx={{ fontSize: 100 }} />
             </Box>
          </Paper>
        </Grid>
        <Grid item xs={12} md={3}>
          <Paper sx={{ p: 3, textAlign: 'center', position: 'relative', overflow: 'hidden' }}>
             <Typography variant="caption" sx={{ opacity: 0.5, fontWeight: 700 }}>ACTIVE TLS VERSIONS</Typography>
             <Typography variant="h3" sx={{ fontWeight: 900, my: 1 }}>{Object.keys(stats.versions).length}</Typography>
             <Box sx={{ position: 'absolute', right: -10, top: -10, opacity: 0.05 }}>
                <HandshakeIcon sx={{ fontSize: 100 }} />
             </Box>
          </Paper>
        </Grid>
        <Grid item xs={12} md={3}>
          <Paper sx={{ p: 3, textAlign: 'center', position: 'relative', overflow: 'hidden' }}>
             <Typography variant="caption" sx={{ opacity: 0.5, fontWeight: 700 }}>UNIQUE CIPHER SUITES</Typography>
             <Typography variant="h3" sx={{ fontWeight: 900, my: 1 }}>{Object.keys(stats.ciphers).length}</Typography>
             <Box sx={{ position: 'absolute', right: -10, top: -10, opacity: 0.05 }}>
                <KeyIcon sx={{ fontSize: 100 }} />
             </Box>
          </Paper>
        </Grid>
        <Grid item xs={12} md={3}>
           <Paper sx={{ p: 3, textAlign: 'center', position: 'relative', overflow: 'hidden', bgcolor: stats.total_violations > 0 ? alpha('#ff1744', 0.05) : 'inherit' }}>
             <Typography variant="caption" sx={{ opacity: 0.5, fontWeight: 700 }}>SECURITY VIOLATIONS</Typography>
             <Typography variant="h3" sx={{ fontWeight: 900, my: 1, color: stats.total_violations > 0 ? '#ff1744' : '#00e676' }}>
                {stats.total_violations}
             </Typography>
             <Box sx={{ position: 'absolute', right: -10, top: -10, opacity: 0.05 }}>
                <WarningIcon sx={{ fontSize: 100 }} />
             </Box>
          </Paper>
        </Grid>

        {/* Charts Row */}
        <Grid item xs={12} md={6}>
          <Paper sx={{ p: 3, height: 400 }}>
             <Typography variant="subtitle2" sx={{ fontWeight: 800, mb: 3, display: 'flex', alignItems: 'center', gap: 1 }}>
                <FlagIcon fontSize="small" sx={{ color: '#00e5ff' }} /> TLS VERSION DISTRIBUTION
             </Typography>
             <ResponsiveContainer width="100%" height="80%">
                <PieChart>
                  <Pie
                    data={versionData}
                    innerRadius={60}
                    outerRadius={100}
                    paddingAngle={5}
                    dataKey="value"
                  >
                    {versionData.map((entry, index) => (
                      <Cell key={`cell-${index}`} fill={COLORS[index % COLORS.length]} />
                    ))}
                  </Pie>
                  <RechartsTooltip />
                  <Legend verticalAlign="bottom" height={36}/>
                </PieChart>
             </ResponsiveContainer>
          </Paper>
        </Grid>

        <Grid item xs={12} md={6}>
          <Paper sx={{ p: 3, height: 400, display: 'flex', flexDirection: 'column' }}>
             <Typography variant="subtitle2" sx={{ fontWeight: 800, mb: 3, display: 'flex', alignItems: 'center', gap: 1 }}>
                <LockIcon fontSize="small" sx={{ color: '#7c4dff' }} /> CIPHER STATUS MATRIX
             </Typography>
             <Box sx={{ flexGrow: 1, display: 'grid', gridTemplateColumns: 'repeat(2, 1fr)', gap: 2, overflowY: 'auto', pr: 1, '&::-webkit-scrollbar': { width: '4px' }, '&::-webkit-scrollbar-thumb': { backgroundColor: 'rgba(255,255,255,0.1)' } }}>
               {cipherData.length > 0 ? cipherData.map((cipher, idx) => {
                 // Determine faux status based on index or name
                 const isWeak = cipher.name.includes('RC4') || cipher.name.includes('DES') || cipher.name.includes('MD5');
                 const isStrong = cipher.name.includes('GCM') || cipher.name.includes('CHACHA20');
                 const statusColor = isWeak ? '#ff1744' : isStrong ? '#00e676' : '#ff9100';
                 
                 return (
                   <Box key={idx} sx={{ p: 1.5, borderRadius: '8px', bgcolor: alpha(statusColor, 0.05), border: `1px solid ${alpha(statusColor, 0.2)}`, display: 'flex', flexDirection: 'column', gap: 1 }}>
                     <Box display="flex" justifyContent="space-between" alignItems="flex-start">
                       <Typography variant="caption" sx={{ fontWeight: 800, color: statusColor, fontSize: '0.6rem' }}>
                         {isWeak ? 'OBSOLETE' : isStrong ? 'AEAD SECURE' : 'ACCEPTABLE'}
                       </Typography>
                       <Chip label={cipher.value} size="small" sx={{ height: 16, fontSize: '0.6rem', bgcolor: alpha(statusColor, 0.2), color: statusColor, fontWeight: 900 }} />
                     </Box>
                     <Typography variant="body2" sx={{ fontWeight: 800, fontFamily: '"JetBrains Mono", monospace', fontSize: '0.75rem', wordBreak: 'break-all', lineHeight: 1.2 }}>
                       {cipher.name}
                     </Typography>
                   </Box>
                 );
               }) : (
                 <Typography variant="caption" sx={{ color: 'rgba(255,255,255,0.3)', gridColumn: 'span 2', textAlign: 'center', mt: 5 }}>NO CIPHER TELEMETRY</Typography>
               )}
             </Box>
          </Paper>
        </Grid>

        {/* Violations Timeline */}
        <Grid item xs={12}>
          <Paper sx={{ p: 0, borderRadius: '20px', overflow: 'hidden' }}>
            <Box p={3} borderBottom="1px solid rgba(255,255,255,0.05)" display="flex" justifyContent="space-between" alignItems="center">
              <Typography variant="h6" sx={{ fontWeight: 800 }}>CRYPTOGRAPHIC SECURITY TIMELINE</Typography>
              <Chip label="LAST 10 EVENTS" size="small" variant="outlined" sx={{ borderColor: 'rgba(255,255,255,0.1)' }} />
            </Box>
            <Box sx={{ p: 3, display: 'flex', flexDirection: 'column', gap: 0, position: 'relative', ml: 2 }}>
              {/* Timeline vertical bar */}
              <Box sx={{ position: 'absolute', top: 10, bottom: 20, left: 11, width: 2, bgcolor: 'rgba(255,255,255,0.1)' }} />
              
              {stats.alerts.length === 0 ? (
                <Box sx={{ py: 6, textAlign: 'center' }}>
                  <SafeIcon sx={{ fontSize: 40, color: 'rgba(255,255,255,0.05)', mb: 2 }} />
                  <Typography variant="body2" sx={{ color: 'rgba(255,255,255,0.2)' }}>NO CRYPTOGRAPHIC VIOLATIONS DETECTED</Typography>
                </Box>
              ) : (
                stats.alerts.map((alert, idx) => (
                  <Box key={idx} sx={{ display: 'flex', gap: 2, position: 'relative', pb: 3 }}>
                     <Box sx={{ mt: 0.5, zIndex: 1 }}>
                       <Box sx={{ width: 24, height: 24, borderRadius: '50%', bgcolor: '#101827', border: `2px solid ${getSeverityColor(alert.severity)}`, display: 'flex', alignItems: 'center', justifyContent: 'center' }}>
                         <Box sx={{ width: 8, height: 8, borderRadius: '50%', bgcolor: getSeverityColor(alert.severity) }} />
                       </Box>
                     </Box>
                     <Box sx={{ flexGrow: 1, p: 2, borderRadius: '12px', bgcolor: 'rgba(255,255,255,0.02)', border: '1px solid rgba(255,255,255,0.05)' }}>
                        <Box display="flex" justifyContent="space-between" mb={1}>
                           <Typography variant="body2" sx={{ fontWeight: 800, color: getSeverityColor(alert.severity) }}>{alert.category}</Typography>
                           <Typography variant="caption" sx={{ color: 'rgba(255,255,255,0.4)', fontSize: '0.6rem', fontWeight: 800 }}>{new Date(alert.timestamp).toLocaleTimeString()}</Typography>
                        </Box>
                        <Typography variant="caption" sx={{ color: 'rgba(255,255,255,0.6)', display: 'block', mb: 1, lineHeight: 1.3 }}>
                           {alert.description}
                        </Typography>
                        <Box display="flex" alignItems="center" gap={1}>
                           <Chip 
                             label={alert.severity} 
                             size="small" 
                             sx={{ height: 18, fontSize: '0.55rem', fontWeight: 800, bgcolor: alpha(getSeverityColor(alert.severity), 0.1), color: getSeverityColor(alert.severity) }} 
                           />
                           <Typography variant="caption" sx={{ color: 'rgba(255,255,255,0.3)', fontSize: '0.65rem', fontFamily: '"JetBrains Mono", monospace' }}>
                             {alert.src_ip} → {alert.dst_ip}
                           </Typography>
                        </Box>
                     </Box>
                  </Box>
                ))
              )}
            </Box>
          </Paper>
        </Grid>

        {/* Remediation Panel */}
        <Grid item xs={12}>
           <Paper sx={{ 
             p: 3, 
             background: 'linear-gradient(to right, rgba(0, 229, 255, 0.05), rgba(124, 77, 255, 0.05))',
             border: '1px solid rgba(0, 229, 255, 0.1)'
           }}>
              <Box display="flex" alignItems="center" gap={2} mb={2}>
                 <Avatar sx={{ bgcolor: 'rgba(0, 229, 255, 0.1)', color: '#00e5ff' }}>
                    <InfoIcon />
                 </Avatar>
                 <Box>
                    <Typography variant="h6" sx={{ fontWeight: 800 }}>CRYPTOGRAPHIC RECOMMENDATIONS</Typography>
                    <Typography variant="caption">EXPERT GUIDANCE FOR ADDRESSING AUDIT FINDINGS</Typography>
                 </Box>
              </Box>
              <Grid container spacing={2}>
                 <Grid item xs={12} md={4}>
                    <Typography variant="subtitle2" sx={{ color: '#00e5ff', fontWeight: 700, mb: 1 }}>DEPRECATE SSLv3/TLS 1.0</Typography>
                    <Typography variant="caption" display="block">
                       Disable support for pre-TLS 1.2 protocols on all web servers and applications to mitigate POODLE and BEAST attacks.
                    </Typography>
                 </Grid>
                 <Grid item xs={12} md={4}>
                    <Typography variant="subtitle2" sx={{ color: '#7c4dff', fontWeight: 700, mb: 1 }}>UPGRADE CIPHER SUITES</Typography>
                    <Typography variant="caption" display="block">
                       Transition to AEAD ciphers (AES-GCM/ChaCha20-Poly1305) and prefer ECDHE for Forward Secrecy.
                    </Typography>
                 </Grid>
                 <Grid item xs={12} md={4}>
                    <Typography variant="subtitle2" sx={{ color: '#ff9100', fontWeight: 700, mb: 1 }}>CERTIFICATE ROTATION</Typography>
                    <Typography variant="caption" display="block">
                       Ensure automated rotation of certificates nearing expiry. Deprecate SHA-1 signatures in favor of SHA-256.
                    </Typography>
                 </Grid>
              </Grid>
           </Paper>
        </Grid>
      </Grid>
    </Box>
  );
};

export default CryptoMonitor;
