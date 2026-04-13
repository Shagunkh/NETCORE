import React, { useState, useEffect } from 'react';
import {
  Paper,
  Typography,
  Box,
  Grid,
  Card,
  CardContent,
  Chip,
  LinearProgress,
  Button,
  Alert,
  Table,
  TableBody,
  TableCell,
  TableContainer,
  TableHead,
  TableRow,
  alpha,
  useTheme,
  Avatar,
  IconButton,
  CircularProgress
} from '@mui/material';
import {
  Warning as WarningIcon,
  Error as ErrorIcon,
  Science as ScienceIcon,
  Biotech as BiotechIcon,
  BugReport as BugIcon,
  AutoGraph as AutoGraphIcon,
  Psychology as PsychologyIcon,
  Security as SecurityIcon,
  Code as CodeIcon,
  Refresh as RefreshIcon
} from '@mui/icons-material';
import { 
  PieChart, Pie, Cell, AreaChart, Area, XAxis, YAxis, CartesianGrid, Tooltip as RechartsTooltip, ResponsiveContainer 
} from 'recharts';
import api from '../services/api';

const GANZeroDay = () => {
  const theme = useTheme();
  const [ganStats, setGanStats] = useState(null);
  const [zeroDayAlerts, setZeroDayAlerts] = useState([]);
  const [loading, setLoading] = useState(true);
  const [generating, setGenerating] = useState(false);

  useEffect(() => {
    loadGanData();
    const interval = setInterval(loadGanData, 30000);
    return () => clearInterval(interval);
  }, []);

  const loadGanData = async () => {
    try {
      const stats = await api.get('/gan/stats');
      setGanStats(stats.data);
      const alerts = await api.get('/gan/zero-day-alerts');
      setZeroDayAlerts(alerts.data);
    } catch (error) {
      console.error('Failed to load GAN data:', error);
    } finally {
      setLoading(false);
    }
  };

  const generateTestZeroDay = async () => {
    setGenerating(true);
    try {
      const response = await api.post('/gan/generate-test');
      loadGanData();
    } catch (error) {
      console.error('Failed to generate test data:', error);
    } finally {
      setGenerating(false);
    }
  };

  if (loading) {
    return (
      <Box sx={{ py: 10, textAlign: 'center' }}>
        <CircularProgress size={30} sx={{ color: '#00e5ff' }} />
        <Typography variant="caption" display="block" sx={{ mt: 2, color: 'rgba(255,255,255,0.3)' }}>SYNCHRONIZING GAN MODELS...</Typography>
      </Box>
    );
  }

  return (
    <Box>
      <Paper sx={{ p: 3, mb: 3, borderRadius: '20px' }}>
        <Box display="flex" justifyContent="space-between" alignItems="flex-start" mb={4}>
          <Box>
            <Box display="flex" alignItems="center" gap={1.5} mb={0.5}>
              <Box sx={{ width: 4, height: 16, borderRadius: 1, bgcolor: '#00e5ff' }} />
              <Typography variant="h6" sx={{ fontWeight: 800, letterSpacing: '0.5px' }}>
                GAN ZERO-DAY THREAT ENGINE
              </Typography>
              <Chip 
                label="NEURAL ANALYSIS ACTIVE" 
                size="small" 
                sx={{ 
                  bgcolor: 'rgba(0, 229, 255, 0.1)', 
                  color: '#00e5ff', 
                  border: '1px solid #00e5ff',
                  fontSize: '0.65rem',
                  fontWeight: 800,
                  ml: 2
                }} 
              />
            </Box>
            <Typography variant="caption" sx={{ color: 'rgba(255,255,255,0.4)', ml: 2.5 }}>
              Generative Adversarial Network identifying novel attack vectors via anomaly correlation
            </Typography>
          </Box>
          <Box display="flex" gap={2}>
             <Button
                variant="outlined"
                size="small"
                startIcon={generating ? <CircularProgress size={16} color="inherit" /> : <ScienceIcon />}
                onClick={generateTestZeroDay}
                disabled={generating}
                sx={{ 
                  borderRadius: '8px',
                  borderColor: 'rgba(255,255,255,0.1)', 
                  color: 'rgba(255,255,255,0.6)',
                  fontWeight: 700,
                  fontSize: '0.7rem',
                  '&:hover': { borderColor: '#00e5ff', color: '#00e5ff' }
                }}
              >
                GENERATE SIMULATION
              </Button>
              <IconButton size="small" onClick={loadGanData} sx={{ bgcolor: 'rgba(255,255,255,0.03)' }}>
                <RefreshIcon fontSize="small" sx={{ color: 'rgba(255,255,255,0.6)' }} />
              </IconButton>
          </Box>
        </Box>

        <Grid container spacing={3}>
           {/* Confidence Meter (Dial) */}
           <Grid item xs={12} md={4}>
             <Box sx={{ p: 2, height: 280, borderRadius: '16px', bgcolor: 'rgba(255,255,255,0.01)', border: '1px solid rgba(255,255,255,0.03)', position: 'relative' }}>
               <Typography variant="caption" sx={{ color: 'rgba(255,255,255,0.4)', fontWeight: 800, mb: 1, display: 'flex', alignItems: 'center', gap: 1 }}>
                 <AutoGraphIcon fontSize="small" /> DETECTION CONFIDENCE
               </Typography>
               <ResponsiveContainer width="100%" height="90%">
                 <PieChart>
                   <Pie
                     data={[
                       { name: 'Confidence', value: ganStats?.detection_rate * 100 || 0, fill: '#00e5ff' },
                       { name: 'Uncertainty', value: 100 - (ganStats?.detection_rate * 100 || 0), fill: 'rgba(255,255,255,0.05)' }
                     ]}
                     cx="50%" cy="75%" startAngle={180} endAngle={0} innerRadius="60%" outerRadius="80%" dataKey="value" stroke="none"
                   >
                     <Cell key="cell-0" fill="#00e5ff" />
                     <Cell key="cell-1" fill="rgba(255,255,255,0.05)" />
                   </Pie>
                 </PieChart>
               </ResponsiveContainer>
               <Box sx={{ position: 'absolute', top: '70%', left: '50%', transform: 'translate(-50%, -50%)', textAlign: 'center' }}>
                 <Typography variant="h3" sx={{ fontWeight: 900, color: '#00e5ff' }}>{(ganStats?.detection_rate * 100 || 0).toFixed(1)}%</Typography>
               </Box>
             </Box>
           </Grid>

           {/* Synthetic Distribution Area Chart */}
           <Grid item xs={12} md={8}>
             <Box sx={{ p: 2, height: 280, borderRadius: '16px', bgcolor: 'rgba(255,255,255,0.01)', border: '1px solid rgba(255,255,255,0.03)' }}>
               <Typography variant="caption" sx={{ color: 'rgba(255,255,255,0.4)', fontWeight: 800, mb: 1, display: 'flex', alignItems: 'center', gap: 1 }}>
                 <BugIcon fontSize="small" /> SYNTHETIC ANOMALY DISTRIBUTION
               </Typography>
               <ResponsiveContainer width="100%" height="90%">
                 <AreaChart data={[
                   { cycle: 'T-5', real: 120, synt: 10 },
                   { cycle: 'T-4', real: 130, synt: 25 },
                   { cycle: 'T-3', real: 100, synt: parseInt(ganStats?.synthetic_samples / 4 || 15) },
                   { cycle: 'T-2', real: 140, synt: parseInt(ganStats?.synthetic_samples / 2 || 35) },
                   { cycle: 'T-1', real: 110, synt: parseInt(ganStats?.synthetic_samples || 42) }
                 ]} margin={{ top: 20, right: 10, left: -20, bottom: 0 }}>
                   <defs>
                     <linearGradient id="colorSynt" x1="0" y1="0" x2="0" y2="1">
                       <stop offset="5%" stopColor="#ff1744" stopOpacity={0.8}/>
                       <stop offset="95%" stopColor="#ff1744" stopOpacity={0}/>
                     </linearGradient>
                     <linearGradient id="colorReal" x1="0" y1="0" x2="0" y2="1">
                       <stop offset="5%" stopColor="#00e5ff" stopOpacity={0.3}/>
                       <stop offset="95%" stopColor="#00e5ff" stopOpacity={0}/>
                     </linearGradient>
                   </defs>
                   <CartesianGrid strokeDasharray="3 3" stroke="rgba(255,255,255,0.05)" vertical={false} />
                   <XAxis dataKey="cycle" stroke="rgba(255,255,255,0.3)" tick={{fontSize: 10}} axisLine={false} tickLine={false} />
                   <YAxis stroke="rgba(255,255,255,0.3)" tick={{fontSize: 10}} axisLine={false} tickLine={false} />
                   <RechartsTooltip contentStyle={{ backgroundColor: '#101827', border: '1px solid rgba(255,255,255,0.1)' }} />
                   <Area type="monotone" dataKey="real" stroke="#00e5ff" fillOpacity={1} fill="url(#colorReal)" name="Baseline Traffic" />
                   <Area type="bump" dataKey="synt" stroke="#ff1744" fillOpacity={1} fill="url(#colorSynt)" name="GAN Synthetics" />
                 </AreaChart>
               </ResponsiveContainer>
             </Box>
           </Grid>
        </Grid>
      </Paper>

      <Grid container spacing={3}>
        <Grid item xs={12}>
          <Paper sx={{ p: 3, borderRadius: '20px' }}>
             <Box display="flex" alignItems="center" gap={1} mb={3}>
                <WarningIcon sx={{ color: '#ff1744', fontSize: 20 }} />
                <Typography variant="subtitle2" sx={{ fontWeight: 800, color: 'rgba(255,255,255,0.4)', letterSpacing: '1px' }}>
                  ANOMALOUS ZERO-DAY ALERTS
                </Typography>
             </Box>
            
            <TableContainer sx={{ '& .MuiTableCell-root': { py: 2, borderColor: 'rgba(255,255,255,0.05)' } }}>
              <Table size="small">
                <TableHead>
                  <TableRow>
                    <TableCell sx={{ color: 'rgba(255,255,255,0.3)', fontWeight: 800, fontSize: '0.7rem' }}>DETECTION TIME</TableCell>
                    <TableCell sx={{ color: 'rgba(255,255,255,0.3)', fontWeight: 800, fontSize: '0.7rem' }}>ORIGIN NODE</TableCell>
                    <TableCell sx={{ color: 'rgba(255,255,255,0.3)', fontWeight: 800, fontSize: '0.7rem' }}>TARGET VECTOR</TableCell>
                    <TableCell sx={{ color: 'rgba(255,255,255,0.3)', fontWeight: 800, fontSize: '0.7rem' }}>GAN CONFIDENCE SCORE</TableCell>
                    <TableCell sx={{ color: 'rgba(255,255,255,0.3)', fontWeight: 800, fontSize: '0.7rem' }}>ANOMALY ANALYSIS</TableCell>
                  </TableRow>
                </TableHead>
                <TableBody>
                  {zeroDayAlerts.length === 0 ? (
                    <TableRow>
                      <TableCell colSpan={5} align="center" sx={{ py: 10 }}>
                        <Box sx={{ opacity: 0.2, textAlign: 'center' }}>
                          <BugIcon sx={{ fontSize: 48, mb: 1 }} />
                          <Typography variant="body2" fontWeight={700}>SYSTEM QUARTER-STATE: NO ANOMALIES DETECTED</Typography>
                        </Box>
                      </TableCell>
                    </TableRow>
                  ) : (
                    zeroDayAlerts.map((alert, idx) => (
                      <TableRow key={idx} sx={{ '&:hover': { bgcolor: 'rgba(255,255,255,0.01)' } }}>
                        <TableCell sx={{ color: 'rgba(255,255,255,0.6)', fontSize: '0.8rem' }}>{alert.timestamp}</TableCell>
                        <TableCell>
                          <Typography fontFamily='"JetBrains Mono", monospace' sx={{ fontWeight: 700, color: '#ff1744' }}>{alert.src_ip}</Typography>
                        </TableCell>
                        <TableCell sx={{ fontFamily: '"JetBrains Mono", monospace' }}>{alert.dst_ip}</TableCell>
                        <TableCell sx={{ width: '150px' }}>
                          <Box display="flex" alignItems="center" gap={1.5}>
                             <Box sx={{ 
                               width: 8, height: 8, borderRadius: '50%', 
                               bgcolor: alert.gan_score > 0.9 ? '#ff1744' : '#ff9100',
                               boxShadow: `0 0 10px ${alert.gan_score > 0.9 ? '#ff1744' : '#ff9100'}`
                             }} />
                             <Typography variant="body2" sx={{ fontWeight: 900 }}>{alert.gan_score.toFixed(3)}</Typography>
                          </Box>
                        </TableCell>
                        <TableCell>
                          <Typography variant="caption" sx={{ color: 'rgba(255,255,255,0.4)', fontStyle: 'italic' }}>
                            {alert.explanation || 'UNCATEGORIZED SYNTHETIC ANOMALY'}
                          </Typography>
                        </TableCell>
                      </TableRow>
                    ))
                  )}
                </TableBody>
              </Table>
            </TableContainer>
          </Paper>
        </Grid>
        
        <Grid item xs={12}>
           <Box sx={{ 
              p: 3, 
              borderRadius: '20px', 
              bgcolor: alpha('#00e5ff', 0.03), 
              border: `1px solid ${alpha('#00e5ff', 0.1)}`,
              display: 'flex',
              alignItems: 'center',
              gap: 3
           }}>
              <Avatar sx={{ bgcolor: alpha('#00e5ff', 0.1), color: '#00e5ff' }}>
                 <ScienceIcon />
              </Avatar>
              <Box>
                 <Typography variant="subtitle2" sx={{ fontWeight: 800, color: '#00e5ff', mb: 0.5 }}>ENGINE ARCHITECTURE: GAN V3.2</Typography>
                 <Typography variant="body2" sx={{ color: 'rgba(255,255,255,0.4)', lineHeight: 1.6 }}>
                    Neural engine utilizes Generative Adversarial Networks to simulate adversarial behavior. By pitting a Generator against a Discriminator, the system autonomously identifies deviations from baseline telemetry that conventional signature-based systems bypass.
                 </Typography>
              </Box>
           </Box>
        </Grid>
      </Grid>
    </Box>
  );
};

export default GANZeroDay;