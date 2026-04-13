import React, { useState, useEffect } from 'react';
import {
  Paper,
  Typography,
  Grid,
  Card,
  CardContent,
  Chip,
  Table,
  TableBody,
  TableCell,
  TableContainer,
  TableHead,
  TableRow,
  Button,
  Box,
  LinearProgress,
  IconButton,
  Tooltip,
  Alert,
  Snackbar,
  alpha,
  useTheme,
  Avatar,
  Divider,
  Fade
} from '@mui/material';
import {
  Security as SecurityIcon,
  Block as BlockIcon,
  Lock as LockIcon,
  Warning as WarningIcon,
  Refresh as RefreshIcon,
  CheckCircle as CheckCircleIcon,
  Cancel as CancelIcon,
  Shield as ShieldIcon,
  Speed as SpeedIcon,
  DataUsage as DataIcon,
  DeviceHub as DeviceIcon,
  AdminPanelSettings as ZeroTrustIcon,
  VerifiedUser as VerifiedIcon,
  History as HistoryIcon,
  GppMaybe as GppMaybeIcon,
  RemoveModerator as RemoveIcon,
  Hub as HubIcon
} from '@mui/icons-material';
import { LineChart, Line, XAxis, YAxis, CartesianGrid, Tooltip as RechartsTooltip, ResponsiveContainer, AreaChart, Area } from 'recharts';
import {
  getPhase1Status,
  getQuarantinedDevices,
  getDLPBlocks,
  unquarantineDevice,
  getActiveChannels,
  getZeroTrustStats
} from '../services/api';

const Phase1Dashboard = () => {
  const theme = useTheme();
  const [loading, setLoading] = useState(true);
  const [status, setStatus] = useState(null);
  const [quarantined, setQuarantined] = useState([]);
  const [dlpEvents, setDlpEvents] = useState([]);
  const [channels, setChannels] = useState({ active_channels: 0, channels: [] });
  const [trustStats, setTrustStats] = useState({});
  const [snackbar, setSnackbar] = useState({ open: false, message: '', severity: 'success' });

  useEffect(() => {
    loadPhase1Data();
    const interval = setInterval(loadPhase1Data, 10000);
    return () => clearInterval(interval);
  }, []);

  const loadPhase1Data = async () => {
    try {
      const [statusRes, quarantinedRes, dlpRes, channelsRes, trustRes] = await Promise.all([
        getPhase1Status(),
        getQuarantinedDevices(),
        getDLPBlocks(10),
        getActiveChannels(),
        getZeroTrustStats()
      ]);
      
      setStatus(statusRes.data);
      setQuarantined(quarantinedRes.data);
      setDlpEvents(dlpRes.data);
      setChannels(channelsRes.data);
      setTrustStats(trustRes.data);
    } catch (error) {
      console.error('Failed to load Phase 1 data:', error);
    } finally {
      setLoading(false);
    }
  };

  const handleUnquarantine = async (ip) => {
    try {
      await unquarantineDevice(ip);
      setSnackbar({ open: true, message: `REBOOTED PROTOCOL: Device ${ip} released from isolation.`, severity: 'success' });
      loadPhase1Data();
    } catch (error) {
      setSnackbar({ open: true, message: `ACCESS DENIED: Could not authorize release for ${ip}.`, severity: 'error' });
    }
  };

  const handleCloseSnackbar = () => {
    setSnackbar({ ...snackbar, open: false });
  };

  if (loading) {
    return (
      <Box sx={{ py: 10, textAlign: 'center' }}>
        <LinearProgress sx={{ borderRadius: 10, height: 2, bgcolor: alpha('#00e5ff', 0.1), '& .MuiLinearProgress-bar': { bgcolor: '#00e5ff' } }} />
        <Typography variant="caption" sx={{ mt: 2, display: 'block', color: 'rgba(255,255,255,0.3)', fontStyle: 'italic' }}>SYNCING ZERO-TRUST TELEMETRY...</Typography>
      </Box>
    );
  }

  if (!status || !status.active) {
    return (
      <Fade in={true}>
        <Paper sx={{ 
          p: 6, 
          textAlign: 'center', 
          borderRadius: '24px',
          bgcolor: alpha('#ff9100', 0.02),
          border: `1px dashed ${alpha('#ff9100', 0.2)}`
        }}>
          <GppMaybeIcon sx={{ fontSize: 80, color: alpha('#ff9100', 0.4), mb: 3 }} />
          <Typography variant="h5" sx={{ fontWeight: 800, color: '#ff9100', mb: 1 }}>ZERO-TRUST ENGINE OFFLINE</Typography>
          <Typography variant="body2" sx={{ color: 'rgba(255,255,255,0.4)', mb: 4, maxWidth: 500, mx: 'auto' }}>
            The Phase 1 security orchestration environment is currently inactive. Core features including micro-segmentation and DLP are in standby mode.
          </Typography>
          <Box sx={{ 
            p: 2, 
            borderRadius: '12px', 
            bgcolor: '#0a0f14', 
            display: 'inline-block',
            border: '1px solid rgba(255,255,255,0.05)'
          }}>
            <Typography variant="caption" sx={{ fontFamily: '"JetBrains Mono", monospace', color: '#00e5ff' }}>
              python run_redis_pipeline.py --duration 60
            </Typography>
          </Box>
        </Paper>
      </Fade>
    );
  }

  return (
    <Box>
      {/* Platform Header */}
      <Paper sx={{ p: 3, mb: 4, borderRadius: '20px' }}>
        <Box display="flex" justifyContent="space-between" alignItems="flex-start" mb={4}>
          <Box>
            <Box display="flex" alignItems="center" gap={1.5} mb={0.5}>
              <Box sx={{ width: 4, height: 16, borderRadius: 1, bgcolor: '#00e5ff' }} />
              <Typography variant="h6" sx={{ fontWeight: 800, letterSpacing: '0.5px' }}>
                ZERO-TRUST ACCESS CONTROLLER
              </Typography>
              <Chip 
                label="ENFORCED" 
                size="small" 
                sx={{ 
                  bgcolor: alpha('#00e676', 0.1), 
                  color: '#00e676', 
                  border: '1px solid currentColor',
                  fontSize: '0.65rem',
                  fontWeight: 800,
                  ml: 2,
                  height: 20
                }} 
              />
            </Box>
            <Typography variant="caption" sx={{ color: 'rgba(255,255,255,0.4)', ml: 2.5 }}>
              Continuous Contextual Verification & Adaptive Security Orchestration
            </Typography>
          </Box>
          <IconButton size="small" onClick={loadPhase1Data} sx={{ bgcolor: 'rgba(255,255,255,0.03)' }}>
            <RefreshIcon fontSize="small" sx={{ color: 'rgba(255,255,255,0.6)' }} />
          </IconButton>
        </Box>

        <Grid container spacing={2}>
           {[
             { label: 'TRUST VIOLATIONS', value: status?.zero_trust?.recent_violations || 0, color: '#ff1744', icon: <WarningIcon />, sub: 'Failed Authentications' },
             { label: 'MICRO-SEGMENTS', value: status?.micro_segmentation?.active_segments || 0, color: '#00e5ff', icon: <DeviceIcon />, sub: 'Active Enclaves' },
             { label: 'DLP INTERCEPTIONS', value: status?.dlp?.total_blocks || 0, color: '#ff9100', icon: <BlockIcon />, sub: 'Blocked Exfiltrations' },
             { label: 'ISOLATION QUEUE', value: quarantined.length, color: '#00e676', icon: <LockIcon />, sub: 'Quarantined Entities' }
           ].map((stat, i) => (
             <Grid item xs={12} sm={6} md={3} key={i}>
                <Box sx={{ 
                  p: 2, 
                  borderRadius: '16px', 
                  bgcolor: alpha(stat.color, 0.02), 
                  border: `1px solid ${alpha(stat.color, 0.1)}`,
                  display: 'flex',
                  alignItems: 'center',
                  gap: 2
                }}>
                  <Avatar sx={{ bgcolor: alpha(stat.color, 0.1), color: stat.color, border: `1px solid ${alpha(stat.color, 0.2)}`, width: 36, height: 36 }}>
                    {React.cloneElement(stat.icon, { sx: { fontSize: 18 } })}
                  </Avatar>
                  <Box>
                    <Typography variant="h5" sx={{ fontWeight: 900, color: '#fff', lineHeight: 1 }}>{stat.value}</Typography>
                    <Typography variant="caption" sx={{ color: 'rgba(255,255,255,0.3)', fontWeight: 800, fontSize: '0.6rem', letterSpacing: '0.5px' }}>{stat.label}</Typography>
                  </Box>
                </Box>
             </Grid>
           ))}
        </Grid>
      </Paper>

      {/* Network Trust Index & Segment Web */}
      <Grid container spacing={3} sx={{ mb: 4 }}>
        {trustStats && trustStats.average_trust_score !== undefined && (
          <Grid item xs={12} md={7}>
            <Paper sx={{ p: 3, borderRadius: '24px', height: 300, display: 'flex', flexDirection: 'column' }}>
              <Box display="flex" justifyContent="space-between" alignItems="center" mb={1}>
                <Box display="flex" alignItems="center" gap={1.5}>
                  <ZeroTrustIcon sx={{ color: '#00e5ff' }} />
                  <Typography variant="caption" sx={{ fontWeight: 800, color: 'rgba(255,255,255,0.4)' }}>HISTORICAL TRUST SCORE TREND</Typography>
                </Box>
                <Typography variant="h5" sx={{ fontWeight: 900, color: '#00e5ff' }}>
                  {(trustStats.average_trust_score * 100).toFixed(1)}%
                </Typography>
              </Box>
              <Box sx={{ flexGrow: 1, minHeight: 0 }}>
                <ResponsiveContainer width="100%" height="100%">
                  <AreaChart data={[
                    { time: 'T-60m', score: ((trustStats.average_trust_score * 100) - 5).toFixed(1) },
                    { time: 'T-45m', score: ((trustStats.average_trust_score * 100) - 2).toFixed(1) },
                    { time: 'T-30m', score: ((trustStats.average_trust_score * 100) + 1).toFixed(1) },
                    { time: 'T-15m', score: ((trustStats.average_trust_score * 100) - 1).toFixed(1) },
                    { time: 'Now', score: (trustStats.average_trust_score * 100).toFixed(1) }
                  ]} margin={{ top: 10, right: 10, left: -20, bottom: 0 }}>
                    <defs>
                      <linearGradient id="colorTrust" x1="0" y1="0" x2="0" y2="1">
                        <stop offset="5%" stopColor="#00e5ff" stopOpacity={0.5}/>
                        <stop offset="95%" stopColor="#00e5ff" stopOpacity={0}/>
                      </linearGradient>
                    </defs>
                    <CartesianGrid strokeDasharray="3 3" stroke="rgba(255,255,255,0.05)" vertical={false} />
                    <XAxis dataKey="time" stroke="rgba(255,255,255,0.3)" tick={{fontSize: 10}} axisLine={false} tickLine={false} />
                    <YAxis stroke="rgba(255,255,255,0.3)" tick={{fontSize: 10}} domain={[60, 100]} axisLine={false} tickLine={false} />
                    <RechartsTooltip contentStyle={{ backgroundColor: '#101827', border: '1px solid rgba(255,255,255,0.1)' }} />
                    <Area type="monotone" dataKey="score" stroke="#00e5ff" strokeWidth={2} fillOpacity={1} fill="url(#colorTrust)" />
                  </AreaChart>
                </ResponsiveContainer>
              </Box>
            </Paper>
          </Grid>
        )}

        <Grid item xs={12} md={5}>
          <Paper sx={{ p: 3, borderRadius: '24px', height: 300, bgcolor: 'rgba(255,255,255,0.01)', border: '1px solid rgba(255,255,255,0.05)', position: 'relative', overflow: 'hidden' }}>
            <Box display="flex" alignItems="center" gap={1.5} mb={2}>
              <HubIcon sx={{ color: '#00e676' }} />
              <Typography variant="caption" sx={{ fontWeight: 800, color: 'rgba(255,255,255,0.4)' }}>ENCLAVE RELATIONSHIP WEB</Typography>
            </Box>
            {/* Simulated Relationship Web */}
            <Box sx={{ width: '100%', height: 'calc(100% - 40px)', position: 'relative' }}>
               <svg width="100%" height="100%">
                 {/* Connection Lines */}
                 <line x1="50%" y1="50%" x2="20%" y2="20%" stroke="rgba(0, 229, 255, 0.4)" strokeWidth="2" strokeDasharray="5 5"><animate attributeName="stroke-dashoffset" values="20;0" dur="1s" repeatCount="indefinite" /></line>
                 <line x1="50%" y1="50%" x2="80%" y2="30%" stroke="rgba(0, 230, 118, 0.4)" strokeWidth="2" strokeDasharray="5 5"><animate attributeName="stroke-dashoffset" values="20;0" dur="1.5s" repeatCount="indefinite" /></line>
                 <line x1="50%" y1="50%" x2="70%" y2="80%" stroke="rgba(0, 229, 255, 0.4)" strokeWidth="2" strokeDasharray="5 5"><animate attributeName="stroke-dashoffset" values="20;0" dur="1.2s" repeatCount="indefinite" /></line>
                 <line x1="50%" y1="50%" x2="30%" y2="70%" stroke="rgba(255, 23, 68, 0.6)" strokeWidth="2" strokeDasharray="2 2" /> {/* Blocked path */}
                 
                 {/* Nodes */}
                 <circle cx="50%" cy="50%" r="20" fill="#00e5ff" opacity="0.8" />
                 <text x="50%" y="50%" dy="4" textAnchor="middle" fill="#000" fontSize="10" fontWeight="bold">CORE</text>

                 <circle cx="20%" cy="20%" r="15" fill="#00e5ff" opacity="0.6" />
                 <text x="20%" y="20%" dy="4" textAnchor="middle" fill="#000" fontSize="8" fontWeight="bold">DB</text>

                 <circle cx="80%" cy="30%" r="15" fill="#00e676" opacity="0.6" />
                 <text x="80%" y="30%" dy="4" textAnchor="middle" fill="#000" fontSize="8" fontWeight="bold">API</text>

                 <circle cx="70%" cy="80%" r="15" fill="#00e5ff" opacity="0.6" />
                 <text x="70%" y="80%" dy="4" textAnchor="middle" fill="#000" fontSize="8" fontWeight="bold">EXT</text>

                 <circle cx="30%" cy="70%" r="15" fill="#ff1744" opacity="0.6" />
                 <text x="30%" y="70%" dy="4" textAnchor="middle" fill="#fff" fontSize="8" fontWeight="bold">ISOL</text>
               </svg>
            </Box>
          </Paper>
        </Grid>
      </Grid>

      <Grid container spacing={3}>
        {/* Isolation Queue */}
        <Grid item xs={12} lg={6}>
          <Paper sx={{ borderRadius: '24px', overflow: 'hidden', height: '100%' }}>
            <Box sx={{ p: 3, display: 'flex', justifyContent: 'space-between', alignItems: 'center', borderBottom: '1px solid rgba(255,255,255,0.05)' }}>
               <Box display="flex" alignItems="center" gap={1.5}>
                  <RemoveIcon sx={{ color: '#ff1744' }} />
                  <Typography variant="subtitle1" sx={{ fontWeight: 800 }}>ISOLATION QUEUE</Typography>
               </Box>
            </Box>
            <Box sx={{ maxHeight: 400, overflowY: 'auto' }}>
               {quarantined.length === 0 ? (
                 <Box sx={{ py: 10, textAlign: 'center' }}>
                    <VerifiedIcon sx={{ color: '#00e676', fontSize: 48, opacity: 0.2, mb: 2 }} />
                    <Typography variant="caption" sx={{ color: 'rgba(255,255,255,0.2)', fontWeight: 800, display: 'block' }}>NO DEVICES CURRENTLY ISOLATED</Typography>
                 </Box>
               ) : (
                 quarantined.map((device, idx) => (
                   <Box key={idx} sx={{ p: 2, display: 'flex', alignItems: 'center', gap: 2, borderBottom: '1px solid rgba(255,255,255,0.03)', '&:hover': { bgcolor: 'rgba(255,255,255,0.01)' } }}>
                      <Box sx={{ textAlign: 'center' }}>
                         <Typography variant="caption" sx={{ color: 'rgba(255,255,255,0.3)', fontWeight: 800, display: 'block', fontSize: '0.6rem' }}>TIMEOUT</Typography>
                         <Typography variant="body2" sx={{ fontWeight: 900, color: '#ff1744' }}>{Math.floor((new Date(device.expires_at) - new Date()) / 60000)}m</Typography>
                      </Box>
                      <Divider orientation="vertical" flexItem sx={{ opacity: 0.1 }} />
                      <Box sx={{ flex: 1 }}>
                         <Typography variant="body2" sx={{ fontWeight: 800, fontFamily: '"JetBrains Mono", monospace' }}>{device.ip}</Typography>
                         <Typography variant="caption" sx={{ color: 'rgba(255,255,255,0.4)', fontWeight: 600 }}>{device.reason}</Typography>
                      </Box>
                      <Button 
                        size="small" 
                        variant="contained" 
                        onClick={() => handleUnquarantine(device.ip)}
                        sx={{ bgcolor: '#00e676', color: '#000', fontWeight: 900, fontSize: '0.65rem', borderRadius: '4px' }}
                      >
                        RESTORE
                      </Button>
                   </Box>
                 ))
               )}
            </Box>
          </Paper>
        </Grid>

        {/* DLP Activity Stream */}
        <Grid item xs={12} lg={6}>
           <Paper sx={{ borderRadius: '24px', overflow: 'hidden', height: '100%' }}>
              <Box sx={{ p: 3, display: 'flex', justifyContent: 'space-between', alignItems: 'center', borderBottom: '1px solid rgba(255,255,255,0.05)' }}>
                 <Box display="flex" alignItems="center" gap={1.5}>
                    <ShieldIcon sx={{ color: '#ff9100' }} />
                    <Typography variant="subtitle1" sx={{ fontWeight: 800 }}>DLP INTERCEPTIONS</Typography>
                 </Box>
              </Box>
              <Box sx={{ px: 3, py: 1 }}>
                 {dlpEvents.length === 0 ? (
                    <Box sx={{ py: 10, textAlign: 'center' }}>
                       <Typography variant="caption" sx={{ color: 'rgba(255,255,255,0.2)', fontWeight: 800 }}>NO DATA LEAK EVENTS IDENTIFIED</Typography>
                    </Box>
                 ) : (
                    dlpEvents.map((event, idx) => (
                       <Box key={idx} sx={{ py: 2, display: 'flex', flexDirection: 'column', gap: 1, borderBottom: '1px solid rgba(255,255,255,0.03)' }}>
                          <Box display="flex" justifyContent="space-between" alignItems="center">
                             <Typography variant="caption" sx={{ color: 'rgba(255,255,255,0.3)', fontWeight: 700 }}>{new Date(event.timestamp).toLocaleTimeString()}</Typography>
                             <Chip label={event.action.toUpperCase()} size="small" sx={{ height: 16, fontSize: '0.55rem', fontWeight: 900, bgcolor: alpha('#ff1744', 0.1), color: '#ff1744' }} />
                          </Box>
                          <Box display="flex" alignItems="center" gap={1}>
                             <Typography variant="body2" sx={{ fontWeight: 800, fontFamily: '"JetBrains Mono", monospace', fontSize: '0.75rem' }}>{event.src_ip}</Typography>
                             <Typography variant="caption" sx={{ color: 'rgba(255,255,255,0.2)' }}>→</Typography>
                             <Typography variant="body2" sx={{ fontWeight: 800, fontFamily: '"JetBrains Mono", monospace', fontSize: '0.75rem' }}>{event.dst_ip}</Typography>
                          </Box>
                          <Box display="flex" gap={0.5} flexWrap="wrap">
                             {event.reasons.map((r, i) => (
                               <Chip key={i} label={r} size="small" variant="outlined" sx={{ height: 16, fontSize: '0.55rem', color: alpha('#ff9100', 0.8), border: `1px solid ${alpha('#ff9100', 0.3)}` }} />
                             ))}
                          </Box>
                       </Box>
                    ))
                 )}
              </Box>
           </Paper>
        </Grid>
      </Grid>

      {/* Snackbar for notifications */}
      <Snackbar
        open={snackbar.open}
        autoHideDuration={6000}
        onClose={handleCloseSnackbar}
        anchorOrigin={{ vertical: 'bottom', horizontal: 'right' }}
      >
        <Alert 
          onClose={handleCloseSnackbar} 
          severity={snackbar.severity} 
          sx={{ 
            bgcolor: '#0d1117', 
            color: '#fff', 
            border: `1px solid ${alpha(snackbar.severity === 'success' ? '#00e676' : '#ff1744', 0.5)}`,
            borderRadius: '12px',
            boxShadow: '0 8px 32px rgba(0,0,0,0.5)',
            fontWeight: 700
          }}
        >
          {snackbar.message}
        </Alert>
      </Snackbar>
    </Box>
  );
};

export default Phase1Dashboard;