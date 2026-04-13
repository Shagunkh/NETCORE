import React, { useState, useEffect } from 'react';
import {
  Paper,
  Typography,
  Grid,
  Card,
  CardContent,
  Box,
  LinearProgress,
  Chip,
  IconButton,
  Table,
  TableBody,
  TableCell,
  TableContainer,
  TableHead,
  TableRow,
  Button,
  Dialog,
  DialogTitle,
  DialogContent,
  DialogActions,
  Alert,
  alpha,
  useTheme,
  Avatar,
  CircularProgress,
  Tooltip,
  Divider
} from '@mui/material';
import {
  Person as PersonIcon,
  Warning as WarningIcon,
  Refresh as RefreshIcon,
  TrendingUp as TrendingUpIcon,
  TrendingDown as TrendingDownIcon,
  TrendingFlat as TrendingFlatIcon,
  Block as BlockIcon,
  Security as SecurityIcon,
  Psychology as PsychologyIcon,
  Analytics as AnalyticsIcon,
  Assessment as AssessmentIcon,
  ManageAccounts as ManageAccountsIcon,
  Radar as RadarIcon,
  ChevronRight as ChevronRightIcon,
  Visibility as VisibilityIcon
} from '@mui/icons-material';
import { Radar, RadarChart, PolarGrid, PolarAngleAxis, PolarRadiusAxis, ResponsiveContainer, Tooltip as RechartsTooltip } from 'recharts';
import axios from 'axios';

const API_BASE = 'http://localhost:8000/api';

const UEBADashboard = () => {
  const theme = useTheme();
  const [loading, setLoading] = useState(true);
  const [highRiskUsers, setHighRiskUsers] = useState([]);
  const [statistics, setStatistics] = useState({});
  const [alerts, setAlerts] = useState([]);
  const [selectedUser, setSelectedUser] = useState(null);
  const [userProfile, setUserProfile] = useState(null);
  const [openModal, setOpenModal] = useState(false);
  const [investigating, setInvestigating] = useState(false);

  useEffect(() => {
    loadUEBAData();
    const interval = setInterval(loadUEBAData, 30000);
    return () => clearInterval(interval);
  }, []);

  const loadUEBAData = async () => {
    try {
      const [usersRes, statsRes, alertsRes] = await Promise.all([
        axios.get(`${API_BASE}/ueba/users/risk`),
        axios.get(`${API_BASE}/ueba/statistics`),
        axios.get(`${API_BASE}/ueba/alerts`)
      ]);
      setHighRiskUsers(usersRes.data || []);
      setStatistics(statsRes.data || {});
      setAlerts(alertsRes.data || []);
    } catch (error) {
      console.error('Failed to load UEBA data:', error);
    } finally {
      setLoading(false);
    }
  };

  const loadUserProfile = async (userId) => {
    setInvestigating(true);
    setSelectedUser(userId);
    setOpenModal(true);
    try {
      const res = await axios.get(`${API_BASE}/ueba/user/${userId}/risk`);
      setUserProfile(res.data);
    } catch (error) {
      console.error('Failed to load user profile:', error);
    } finally {
      setInvestigating(false);
    }
  };

  const getRiskColor = (level) => {
    switch (level) {
      case 'CRITICAL': return '#ff1744';
      case 'HIGH': return '#ff9100';
      case 'MEDIUM': return '#ffea00';
      case 'LOW': return '#00e5ff';
      default: return '#00e676';
    }
  };

  if (loading) {
    return (
      <Box sx={{ py: 10, textAlign: 'center' }}>
        <CircularProgress size={30} sx={{ color: '#00e5ff' }} />
        <Typography variant="caption" display="block" sx={{ mt: 2, color: 'rgba(255,255,255,0.3)' }}>CORRELATING BEHAVIORAL PATTERNS...</Typography>
      </Box>
    );
  }

  return (
    <Box>
      {/* Header & Stats */}
      <Paper sx={{ p: 3, mb: 3, borderRadius: '20px' }}>
        <Box display="flex" justifyContent="space-between" alignItems="flex-start" mb={4}>
          <Box>
            <Box display="flex" alignItems="center" gap={1.5} mb={0.5}>
              <Box sx={{ width: 4, height: 16, borderRadius: 1, bgcolor: '#00e5ff' }} />
              <Typography variant="h6" sx={{ fontWeight: 800, letterSpacing: '0.5px' }}>
                UEBA — BEHAVIORAL INTELLIGENCE
              </Typography>
              <Chip 
                label={statistics.total_users_monitored > 0 ? "LIVE MONITORING" : "WAITING FOR TELEMETRY"} 
                size="small" 
                sx={{ 
                  bgcolor: statistics.total_users_monitored > 0 ? 'rgba(0, 229, 255, 0.1)' : 'rgba(255, 145, 0, 0.1)', 
                  color: statistics.total_users_monitored > 0 ? '#00e5ff' : '#ff9100', 
                  border: `1px solid ${statistics.total_users_monitored > 0 ? '#00e5ff' : '#ff9100'}`,
                  fontSize: '0.65rem',
                  fontWeight: 800,
                  ml: 2
                }} 
              />
            </Box>
            <Typography variant="caption" sx={{ color: 'rgba(255,255,255,0.4)', ml: 2.5 }}>
              Insider threat detection and account compromise identification via deep heuristic analysis
            </Typography>
          </Box>
          <IconButton size="small" onClick={loadUEBAData} sx={{ bgcolor: 'rgba(255,255,255,0.03)' }}>
            <RefreshIcon fontSize="small" sx={{ color: 'rgba(255,255,255,0.6)' }} />
          </IconButton>
        </Box>

        <Grid container spacing={2}>
           {[
             { label: 'USERS MONITORED', value: statistics.total_users_monitored || 0, color: '#00e5ff', icon: <PersonIcon /> },
             { label: 'BEHAVIORAL ALERTS', value: statistics.total_alerts || 0, color: '#ff1744', icon: <RadarIcon /> },
             { label: 'HIGH RISK ENTITIES', value: statistics.high_risk_count || 0, color: '#ff9100', icon: <PsychologyIcon /> },
             { label: 'CRITICAL ANOMALIES', value: statistics.risk_distribution?.CRITICAL || 0, color: '#ff1744', icon: <AnalyticsIcon /> }
           ].map((stat, i) => (
             <Grid item xs={12} sm={6} md={3} key={i}>
                <Box sx={{ 
                  p: 2, 
                  borderRadius: '16px', 
                  bgcolor: 'rgba(255,255,255,0.02)', 
                  border: '1px solid rgba(255,255,255,0.05)',
                  display: 'flex',
                  alignItems: 'center',
                  gap: 2
                }}>
                  <Avatar sx={{ bgcolor: alpha(stat.color, 0.1), color: stat.color, border: `1px solid ${alpha(stat.color, 0.2)}`, width: 40, height: 40 }}>
                    {stat.icon}
                  </Avatar>
                  <Box>
                    <Typography variant="h4" sx={{ fontWeight: 900, color: stat.color, lineHeight: 1 }}>{stat.value}</Typography>
                    <Typography variant="caption" sx={{ color: 'rgba(255,255,255,0.4)', fontWeight: 700, fontSize: '0.6rem', letterSpacing: '0.5px' }}>{stat.label}</Typography>
                  </Box>
                </Box>
             </Grid>
           ))}
        </Grid>
      </Paper>

      <Grid container spacing={3}>
        {/* High Risk Entities */}
        <Grid item xs={12} lg={8}>
          <Paper sx={{ p: 3, borderRadius: '20px', height: '100%' }}>
            <Box display="flex" alignItems="center" gap={1} mb={3}>
                <WarningIcon sx={{ color: '#ff1744', fontSize: 20 }} />
                <Typography variant="subtitle2" sx={{ fontWeight: 800, color: 'rgba(255,255,255,0.4)', letterSpacing: '1px' }}>
                  HIGH-RISK ENTITY QUEUE
                </Typography>
             </Box>
            
            <TableContainer sx={{ '& .MuiTableCell-root': { py: 2, borderColor: 'rgba(255,255,255,0.05)' } }}>
              <Table size="small">
                <TableHead>
                  <TableRow>
                    <TableCell sx={{ color: 'rgba(255,255,255,0.3)', fontWeight: 800, fontSize: '0.7rem' }}>IDENTITY / ID</TableCell>
                    <TableCell sx={{ color: 'rgba(255,255,255,0.3)', fontWeight: 800, fontSize: '0.7rem' }}>RISK SCORE</TableCell>
                    <TableCell sx={{ color: 'rgba(255,255,255,0.3)', fontWeight: 800, fontSize: '0.7rem' }}>SEVERITY</TableCell>
                    <TableCell sx={{ color: 'rgba(255,255,255,0.3)', fontWeight: 800, fontSize: '0.7rem' }}>ANOMALIES</TableCell>
                    <TableCell sx={{ color: 'rgba(255,255,255,0.3)', fontWeight: 800, fontSize: '0.7rem' }} align="right">ACTION</TableCell>
                  </TableRow>
                </TableHead>
                <TableBody>
                  {highRiskUsers.length === 0 ? (
                    <TableRow>
                      <TableCell colSpan={5} align="center" sx={{ py: 6 }}>
                        <Typography variant="body2" sx={{ color: 'rgba(255,255,255,0.2)', fontWeight: 700 }}>NO HIGH-RISK BEHAVIORS IDENTIFIED</Typography>
                      </TableCell>
                    </TableRow>
                  ) : (
                    highRiskUsers.map((user) => (
                      <TableRow key={user.user_id} sx={{ '&:hover': { bgcolor: 'rgba(255,255,255,0.01)' } }}>
                        <TableCell>
                          <Box display="flex" alignItems="center" gap={1.5}>
                             <Avatar sx={{ width: 32, height: 32, bgcolor: 'rgba(255,255,255,0.03)', border: '1px solid rgba(255,255,255,0.08)', fontSize: '0.8rem' }}>
                                <PersonIcon sx={{ fontSize: 18, color: 'rgba(255,255,255,0.5)' }} />
                             </Avatar>
                             <Typography fontFamily='"JetBrains Mono", monospace' sx={{ fontWeight: 700, fontSize: '0.85rem' }}>{user.user_id}</Typography>
                          </Box>
                        </TableCell>
                        <TableCell sx={{ width: '150px' }}>
                          <Box display="flex" alignItems="center" gap={1.5}>
                             <LinearProgress 
                                variant="determinate" 
                                value={user.risk_score * 100} 
                                sx={{ 
                                  flexGrow: 1, height: 4, borderRadius: 2, 
                                  bgcolor: 'rgba(255,255,255,0.05)', 
                                  '& .MuiLinearProgress-bar': { bgcolor: getRiskColor(user.risk_level) } 
                                }} 
                             />
                             <Typography variant="caption" sx={{ fontWeight: 900, minWidth: '35px' }}>{(user.risk_score * 100).toFixed(0)}%</Typography>
                          </Box>
                        </TableCell>
                        <TableCell>
                           <Chip 
                            label={user.risk_level} 
                            size="small" 
                            sx={{ 
                              height: 18, fontSize: '0.6rem', fontWeight: 800, borderRadius: '4px',
                              bgcolor: alpha(getRiskColor(user.risk_level), 0.1),
                              color: getRiskColor(user.risk_level),
                              border: `1px solid ${alpha(getRiskColor(user.risk_level), 0.3)}`
                            }} 
                           />
                        </TableCell>
                        <TableCell sx={{ fontWeight: 700 }}>{user.anomaly_count || 0}</TableCell>
                        <TableCell align="right">
                           <Button 
                              size="small" 
                              variant="outlined"
                              onClick={() => loadUserProfile(user.user_id)}
                              sx={{ 
                                borderRadius: '6px', fontSize: '0.65rem', fontWeight: 800,
                                borderColor: 'rgba(255,255,255,0.1)', color: 'rgba(255,255,255,0.6)',
                                '&:hover': { borderColor: '#00e5ff', color: '#00e5ff' }
                              }}
                           >
                              INVESTIGATE
                           </Button>
                        </TableCell>
                      </TableRow>
                    ))
                  )}
                </TableBody>
              </Table>
            </TableContainer>
          </Paper>
        </Grid>

        {/* Behavioral Feed */}
        <Grid item xs={12} lg={4}>
          <Paper sx={{ p: 3, borderRadius: '20px', height: '100%' }}>
            <Box display="flex" alignItems="center" gap={1} mb={3}>
                <AssessmentIcon sx={{ color: '#ff9100', fontSize: 20 }} />
                <Typography variant="subtitle2" sx={{ fontWeight: 800, color: 'rgba(255,255,255,0.4)', letterSpacing: '1px' }}>
                  RECENT ANOMALY LOG
                </Typography>
             </Box>
            
            <Box sx={{ display: 'flex', flexDirection: 'column', gap: 0, position: 'relative', ml: 2, mt: 1 }}>
               {/* Timeline vertical bar */}
               <Box sx={{ position: 'absolute', top: 10, bottom: 20, left: 11, width: 2, bgcolor: 'rgba(255,255,255,0.1)' }} />
               {alerts.slice(0, 6).map((alert, idx) => (
                  <Box key={idx} sx={{ display: 'flex', gap: 2, position: 'relative', pb: 3 }}>
                     <Box sx={{ mt: 0.5, zIndex: 1 }}>
                       <Box sx={{ width: 24, height: 24, borderRadius: '50%', bgcolor: '#101827', border: `2px solid ${getRiskColor(alert.risk_level)}`, display: 'flex', alignItems: 'center', justifyContent: 'center' }}>
                         <Box sx={{ width: 8, height: 8, borderRadius: '50%', bgcolor: getRiskColor(alert.risk_level) }} />
                       </Box>
                     </Box>
                     <Box sx={{ flexGrow: 1, p: 2, borderRadius: '12px', bgcolor: 'rgba(255,255,255,0.02)', border: '1px solid rgba(255,255,255,0.05)' }}>
                        <Box display="flex" justifyContent="space-between" mb={1}>
                           <Typography variant="body2" sx={{ fontWeight: 700, fontSize: '0.8rem', fontFamily: '"JetBrains Mono", monospace' }}>{alert.user_id}</Typography>
                           <Typography variant="caption" sx={{ color: 'rgba(255,255,255,0.4)', fontSize: '0.6rem', fontWeight: 800 }}>{new Date(alert.timestamp).toLocaleTimeString()}</Typography>
                        </Box>
                        <Typography variant="caption" sx={{ color: 'rgba(255,255,255,0.6)', display: 'block', mb: 1, lineHeight: 1.3 }}>
                           {alert.recommended_action}
                        </Typography>
                        <Box display="flex" alignItems="center" gap={1}>
                           <Chip 
                             label={`${(alert.risk_score * 100).toFixed(0)}% DEVIATION`} 
                             size="small" 
                             sx={{ height: 18, fontSize: '0.55rem', fontWeight: 800, bgcolor: alpha(getRiskColor(alert.risk_level), 0.1), color: getRiskColor(alert.risk_level) }} 
                           />
                           <Typography variant="caption" sx={{ color: 'rgba(255,255,255,0.3)', fontSize: '0.6rem' }}>Action Recorded</Typography>
                        </Box>
                     </Box>
                  </Box>
               ))}
            </Box>
          </Paper>
        </Grid>
      </Grid>

      {/* Investigation Modal */}
      <Dialog 
        open={openModal} 
        onClose={() => setOpenModal(false)} 
        maxWidth="md" 
        fullWidth
        PaperProps={{
          sx: {
            borderRadius: '20px',
            bgcolor: '#0d1117',
            backgroundImage: 'radial-gradient(circle at 50% 0%, rgba(0, 229, 255, 0.05) 0%, transparent 100%)',
            border: '1px solid rgba(255, 255, 255, 0.05)'
          }
        }}
      >
        <DialogTitle sx={{ p: 3, borderBottom: '1px solid rgba(255,255,255,0.05)' }}>
          <Box display="flex" justifyContent="space-between" alignItems="center">
            <Box>
              <Typography variant="caption" sx={{ color: '#00e5ff', fontWeight: 800, letterSpacing: '2px' }}>DEEP BEHAVIORAL INVESTIGATION</Typography>
              <Typography variant="h5" sx={{ fontWeight: 800 }}>ENTITY: {selectedUser}</Typography>
            </Box>
            <IconButton onClick={() => setOpenModal(false)} size="small" sx={{ color: 'rgba(255,255,255,0.2)' }}>
              <RefreshIcon fontSize="small" />
            </IconButton>
          </Box>
        </DialogTitle>
        <DialogContent sx={{ p: 4 }}>
          {investigating ? (
            <Box sx={{ py: 10, textAlign: 'center' }}>
              <CircularProgress size={30} sx={{ color: '#00e5ff' }} />
              <Typography variant="caption" display="block" sx={{ mt: 2, color: 'rgba(255,255,255,0.3)' }}>AGGREGATING HEURISTIC SAMPLES...</Typography>
            </Box>
          ) : userProfile ? (
            <Grid container spacing={3}>
               {/* User Radar Chart */}
               <Grid item xs={12} md={6}>
                 <Box sx={{ p: 2, borderRadius: '16px', bgcolor: 'rgba(255,255,255,0.02)', border: '1px solid rgba(255,255,255,0.05)', height: 280 }}>
                   <Typography variant="caption" sx={{ color: 'rgba(255,255,255,0.4)', fontWeight: 800, mb: 1, display: 'block' }}>USER BEHAVIORAL DEVIATION RADAR</Typography>
                   <ResponsiveContainer width="100%" height="90%">
                     <RadarChart cx="50%" cy="50%" outerRadius="70%" data={[
                       { subject: 'Volumetric Alerts', real: userProfile.anomaly_count * 15 || 80, baseline: 30 },
                       { subject: 'Off-Hours Login', real: userProfile.current_risk_score * 90 || 70, baseline: 20 },
                       { subject: 'Privilege Escalation', real: userProfile.anomaly_count > 2 ? 85 : 10, baseline: 5 },
                       { subject: 'Geo Velocity', real: userProfile.current_risk_score > 0.8 ? 95 : 15, baseline: 10 },
                       { subject: 'Data Exfiltration', real: userProfile.anomaly_count * 10 || 60, baseline: 15 }
                     ]}>
                       <PolarGrid stroke="rgba(255,255,255,0.1)" />
                       <PolarAngleAxis dataKey="subject" tick={{ fill: 'rgba(255,255,255,0.5)', fontSize: 10 }} />
                       <PolarRadiusAxis angle={30} domain={[0, 100]} tick={false} axisLine={false} />
                       <Radar name="Current Behavior" dataKey="real" stroke="#ff1744" fill="#ff1744" fillOpacity={0.3} />
                       <Radar name="Expected Baseline" dataKey="baseline" stroke="#00e5ff" fill="#00e5ff" fillOpacity={0.1} />
                       <RechartsTooltip contentStyle={{ backgroundColor: '#101827', border: '1px solid rgba(255,255,255,0.1)' }} />
                     </RadarChart>
                   </ResponsiveContainer>
                 </Box>
               </Grid>

               <Grid item xs={12} md={6}>
                 <Box sx={{ display: 'flex', flexDirection: 'column', gap: 2 }}>
                   {[
                     { label: 'CALCULATED RISK SCORE', value: `${(userProfile.current_risk_score * 100).toFixed(1)}%`, color: getRiskColor(userProfile.current_risk_level), icon: <VisibilityIcon /> },
                     { label: 'RISK CLASSIFICATION', value: userProfile.current_risk_level, color: getRiskColor(userProfile.current_risk_level), icon: <SecurityIcon /> },
                     { label: 'BASELINE DATA POINTS', value: userProfile.baseline_samples || 0, color: '#fff', icon: <AnalyticsIcon /> },
                     { label: 'DETECTED ANOMALIES', value: userProfile.anomaly_count || 0, color: '#ff1744', icon: <RadarIcon /> }
                   ].map((item, i) => (
                     <Box key={i} sx={{ p: 2, borderRadius: '12px', bgcolor: 'rgba(255,255,255,0.02)', border: '1px solid rgba(255,255,255,0.05)', display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                         <Box display="flex" alignItems="center" gap={1.5}>
                            <Avatar sx={{ width: 28, height: 28, bgcolor: alpha(item.color, 0.1), color: item.color, fontSize: '0.8rem' }}>{React.cloneElement(item.icon, { sx: { fontSize: 16 } })}</Avatar>
                            <Typography variant="caption" sx={{ color: 'rgba(255,255,255,0.4)', fontWeight: 800 }}>{item.label}</Typography>
                         </Box>
                         <Typography variant="h5" sx={{ fontWeight: 900, color: item.color }}>{item.value}</Typography>
                     </Box>
                   ))}
                 </Box>
               </Grid>
               
               <Grid item xs={12}>
                  <Box sx={{ p: 2, borderRadius: '12px', bgcolor: alpha('#ff1744', 0.03), border: '1px solid rgba(255,23,68,0.1)' }}>
                     <Typography variant="body2" sx={{ color: 'rgba(255,255,255,0.5)', lineHeight: 1.6 }}>
                        <WarningIcon sx={{ fontSize: 16, verticalAlign: 'middle', mr: 1, color: '#ff1744' }} />
                        Detected behavior deviates significantly from established baseline. Subject is demonstrating patterns consistent with unauthorized data exfiltration or credential misuse. Recommended protocol: Immediate account isolation and full forensic audit.
                     </Typography>
                  </Box>
               </Grid>
            </Grid>
          ) : (
            <Alert severity="error">Unable to retrieve behavioral profile.</Alert>
          )}
        </DialogContent>
        <DialogActions sx={{ p: 3, borderTop: '1px solid rgba(255,255,255,0.05)' }}>
          <Button onClick={() => setOpenModal(false)} sx={{ color: 'rgba(255,255,255,0.4)', fontWeight: 700 }}>DISMISS</Button>
          <Button variant="contained" sx={{ bgcolor: '#ff1744', '&:hover': { bgcolor: '#d50000' }, fontWeight: 800, borderRadius: '8px' }}>ENFORCE ISOLATION</Button>
        </DialogActions>
      </Dialog>
    </Box>
  );
};
export default UEBADashboard;