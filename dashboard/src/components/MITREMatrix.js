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
  Tooltip,
  Table,
  TableBody,
  TableCell,
  TableContainer,
  TableHead,
  TableRow,
  alpha,
  useTheme,
  Avatar,
  CircularProgress,
  List,
  ListItem
} from '@mui/material';
import {
  Refresh as RefreshIcon,
  Warning as WarningIcon,
  Timeline as TimelineIcon,
  BugReport as BugReportIcon,
  Target as TargetIcon,
  TrackChanges as TrackChangesIcon,
  Shield as ShieldIcon,
  ChevronRight as ChevronRightIcon,
  Analytics as AnalyticsIcon
} from '@mui/icons-material';
import axios from 'axios';

const MITREMatrix = () => {
  const theme = useTheme();
  const [loading, setLoading] = useState(true);
  const [matrix, setMatrix] = useState({});
  const [summary, setSummary] = useState({});
  const [campaigns, setCampaigns] = useState([]);

  useEffect(() => {
    loadMITREData();
    const interval = setInterval(loadMITREData, 30000);
    return () => clearInterval(interval);
  }, []);

  const loadMITREData = async () => {
    try {
      const [matrixRes, summaryRes, campaignsRes] = await Promise.all([
        axios.get('http://localhost:8000/api/mitre/matrix'),
        axios.get('http://localhost:8000/api/mitre/summary'),
        axios.get('http://localhost:8000/api/mitre/campaigns')
      ]);
      setMatrix(matrixRes.data);
      setSummary(summaryRes.data);
      setCampaigns(campaignsRes.data);
    } catch (error) {
      console.error('Failed to load MITRE data:', error);
    } finally {
      setLoading(false);
    }
  };

  const getTacticColor = (count) => {
    if (count > 20) return '#ff1744';
    if (count > 10) return '#ff9100';
    return '#00e5ff';
  };

  if (loading) {
    return (
      <Box sx={{ py: 10, textAlign: 'center' }}>
        <CircularProgress size={30} sx={{ color: '#ff1744' }} />
        <Typography variant="caption" display="block" sx={{ mt: 2, color: 'rgba(255,255,255,0.3)' }}>CALIBRATING MITRE FRAMEWORK...</Typography>
      </Box>
    );
  }

  return (
    <Box>
      {/* Header & Stats Summary */}
      <Paper sx={{ p: 3, mb: 3, borderRadius: '20px' }}>
        <Box display="flex" justifyContent="space-between" alignItems="flex-start" mb={4}>
          <Box>
            <Box display="flex" alignItems="center" gap={1.5} mb={0.5}>
              <Box sx={{ width: 4, height: 16, borderRadius: 1, bgcolor: '#ff1744' }} />
              <Typography variant="h6" sx={{ fontWeight: 800, letterSpacing: '0.5px' }}>
                MITRE ATT&CK® ADVERSARY CORRELATION
              </Typography>
              <Chip 
                label="REAL-TIME MAPPING" 
                size="small" 
                sx={{ 
                  bgcolor: 'rgba(255, 23, 68, 0.1)', 
                  color: '#ff1744', 
                  border: '1px solid #ff1744',
                  fontSize: '0.65rem',
                  fontWeight: 800,
                  ml: 2
                }} 
              />
            </Box>
            <Typography variant="caption" sx={{ color: 'rgba(255,255,255,0.4)', ml: 2.5 }}>
              Mapping tactical telemetry against globally recognized adversary behaviors
            </Typography>
          </Box>
          <IconButton size="small" onClick={loadMITREData} sx={{ bgcolor: 'rgba(255,255,255,0.03)' }}>
            <RefreshIcon fontSize="small" sx={{ color: 'rgba(255,255,255,0.6)' }} />
          </IconButton>
        </Box>

        <Grid container spacing={2}>
           {[
             { label: 'ALERTS ANALYZED', value: summary.total_alerts || 0, color: '#ff1744', icon: <AnalyticsIcon /> },
             { label: 'TECHNIQUES MAPPED', value: summary.mitre_coverage?.techniques_detected || 0, color: '#00e5ff', icon: <BugReportIcon /> },
             { label: 'TACTICS COVERED', value: summary.mitre_coverage?.tactics_detected || 0, color: '#ff9100', icon: <TrackChangesIcon /> },
             { label: 'ACTIVE CAMPAIGNS', value: campaigns.length, color: '#00e676', icon: <TimelineIcon /> }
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
                  <Avatar sx={{ bgcolor: alpha(stat.color, 0.1), color: stat.color, border: `1px solid ${alpha(stat.color, 0.2)}` }}>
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
        {/* Tactics Matrix Heatmap */}
        <Grid item xs={12} lg={8}>
          <Paper sx={{ p: 3, borderRadius: '20px', height: '100%', overflowX: 'auto' }}>
            <Typography variant="subtitle2" sx={{ fontWeight: 800, color: 'rgba(255,255,255,0.4)', mb: 3, letterSpacing: '1px' }}>
              TACTICAL COVERAGE HEATMAP
            </Typography>
            <Box sx={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(130px, 1fr))', gap: 1 }}>
              {Object.entries(matrix).length === 0 ? (
                <Typography color="rgba(255,255,255,0.3)">No mappings yet.</Typography>
              ) : (
                Object.entries(matrix).map(([tacticId, tacticData]) => {
                  const color = getTacticColor(tacticData.total_count);
                  // Calculate opacity based on total count to create a heatmap feel
                  const intensity = Math.min(1, Math.max(0.1, tacticData.total_count / 30));
                  return (
                    <Box key={tacticId} sx={{ 
                      p: 1.5, 
                      borderRadius: '8px', 
                      bgcolor: tacticData.total_count > 0 ? alpha(color, intensity * 0.5) : 'rgba(255,255,255,0.02)', 
                      border: `1px solid ${tacticData.total_count > 0 ? alpha(color, 0.4) : 'rgba(255,255,255,0.05)'}`,
                      display: 'flex',
                      flexDirection: 'column'
                    }}>
                      <Typography variant="caption" sx={{ color: tacticData.total_count > 0 ? '#fff' : 'rgba(255,255,255,0.3)', fontWeight: 800, fontSize: '0.65rem', mb: 0.5 }}>{tacticId}</Typography>
                      <Typography variant="body2" sx={{ fontWeight: 700, mb: 1, flexGrow: 1, fontSize: '0.75rem', lineHeight: 1.2, color: tacticData.total_count > 0 ? '#fff' : 'rgba(255,255,255,0.5)' }}>{tacticData.name}</Typography>
                      <Box display="flex" justifyContent="space-between" alignItems="center">
                        <Typography variant="caption" sx={{ color: 'rgba(255,255,255,0.6)', fontSize: '0.65rem' }}>{Object.keys(tacticData.techniques || {}).length} Techs</Typography>
                        {tacticData.total_count > 0 && (
                          <Typography variant="caption" sx={{ color: color, fontWeight: 900, bgcolor: 'rgba(0,0,0,0.3)', px: 0.5, borderRadius: '4px' }}>
                            {tacticData.total_count}
                          </Typography>
                        )}
                      </Box>
                    </Box>
                  );
                })
              )}
            </Box>
          </Paper>
        </Grid>

        {/* Top Techniques */}
        <Grid item xs={12} lg={4}>
          <Paper sx={{ p: 3, borderRadius: '20px', height: '100%' }}>
            <Typography variant="subtitle2" sx={{ fontWeight: 800, color: 'rgba(255,255,255,0.4)', mb: 3, letterSpacing: '1px' }}>
              CRITICAL TECHNIQUES
            </Typography>
            <List disablePadding>
              {summary.top_techniques?.slice(0, 8).map((tech, idx) => (
                <ListItem 
                  key={idx} 
                  disablePadding 
                  sx={{ 
                    mb: 1, 
                    p: 1.5, 
                    borderRadius: '10px', 
                    bgcolor: 'rgba(255,255,255,0.02)',
                    display: 'flex',
                    justifyContent: 'space-between',
                    alignItems: 'center'
                  }}
                >
                  <Box>
                    <Typography variant="body2" sx={{ fontWeight: 700, fontSize: '0.85rem' }}>{tech.technique_name || tech.technique_id}</Typography>
                    <Typography variant="caption" sx={{ color: 'rgba(255,255,255,0.4)', display: 'block' }}>{tech.technique_id} • {tech.tactic}</Typography>
                  </Box>
                  <Box sx={{ textAlign: 'right' }}>
                    <Typography variant="body2" sx={{ color: '#ff1744', fontWeight: 800 }}>{tech.count}</Typography>
                    <Typography variant="caption" sx={{ color: 'rgba(255,255,255,0.2)', fontSize: '0.6rem' }}>INCIDENTS</Typography>
                  </Box>
                </ListItem>
              ))}
            </List>
          </Paper>
        </Grid>

        {/* Active Campaigns - Kill Chain Flow */}
        <Grid item xs={12}>
          <Paper sx={{ p: 3, borderRadius: '20px', overflow: 'hidden' }}>
            <Typography variant="subtitle2" sx={{ fontWeight: 800, color: 'rgba(255,255,255,0.4)', mb: 3, letterSpacing: '1px' }}>
              KILL CHAIN PROGRESSION (ADVERSARY FLOW)
            </Typography>
            {campaigns.length === 0 ? (
              <Box sx={{ py: 3, textAlign: 'center' }}>
                <Typography variant="caption" sx={{ color: 'rgba(255,255,255,0.3)', fontWeight: 800 }}>NO ACTIVE CAMPAIGNS DETECTED</Typography>
              </Box>
            ) : (
              <Box sx={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
                {campaigns.map((campaign, idx) => {
                  const stages = ['Reconnaissance', 'Initial Access', 'Execution', 'Persistence', 'Privilege Escalation', 'Defense Evasion', 'Credential Access', 'Discovery', 'Lateral Movement', 'Collection', 'Command and Control', 'Exfiltration', 'Impact'];
                  // Attempt to map current phase to an index
                  const currentIndex = Math.max(0, stages.findIndex(s => s.toLowerCase() === campaign.current_phase?.toLowerCase()));
                  
                  return (
                    <Box key={idx} sx={{ position: 'relative', p: 2, bgcolor: 'rgba(255,255,255,0.01)', borderRadius: '12px', border: '1px solid rgba(255,255,255,0.03)' }}>
                      <Box display="flex" justifyContent="space-between" mb={2}>
                        <Typography sx={{ fontFamily: '"JetBrains Mono", monospace', fontWeight: 700, color: '#ff1744' }}>{campaign.ip}</Typography>
                        <Chip label={`${campaign.progression_percentage.toFixed(0)}% PROGRESS`} size="small" sx={{ height: 20, fontSize: '0.65rem', bgcolor: 'rgba(255, 23, 68, 0.1)', color: '#ff1744' }} />
                      </Box>
                      
                      <Box sx={{ display: 'flex', alignItems: 'center', position: 'relative', width: '100%', overflowX: 'auto', pb: 1, '&::-webkit-scrollbar': { height: '4px' }, '&::-webkit-scrollbar-thumb': { backgroundColor: 'rgba(255,255,255,0.1)' } }}>
                        {/* Connecting Line */}
                        <Box sx={{ position: 'absolute', top: '50%', left: 20, right: 20, height: 2, bgcolor: 'rgba(255,255,255,0.1)', zIndex: 0, transform: 'translateY(-50%)' }} />
                        <Box sx={{ position: 'absolute', top: '50%', left: 20, width: `${(currentIndex / Math.max(1, stages.length - 1)) * 100}%`, height: 2, bgcolor: '#ff1744', zIndex: 0, transform: 'translateY(-50%)', transition: 'width 1s ease' }} />
                        
                        {/* Nodes */}
                        {stages.map((stage, sIdx) => {
                          const isPassed = sIdx <= currentIndex;
                          const isActive = sIdx === currentIndex;
                          return (
                            <Box key={sIdx} sx={{ flex: '0 0 auto', width: 120, display: 'flex', flexDirection: 'column', alignItems: 'center', zIndex: 1, px: 1 }}>
                              <Box sx={{ width: 16, height: 16, borderRadius: '50%', bgcolor: isActive ? '#ff1744' : isPassed ? 'rgba(255, 23, 68, 0.4)' : '#101827', border: `2px solid ${isPassed ? '#ff1744' : 'rgba(255,255,255,0.2)'}`, mb: 1, boxShadow: isActive ? '0 0 10px #ff1744' : 'none' }} />
                              <Typography variant="caption" sx={{ fontSize: '0.6rem', fontWeight: isActive ? 800 : 500, color: isActive ? '#fff' : 'rgba(255,255,255,0.4)', textAlign: 'center', lineHeight: 1.1 }}>
                                {stage}
                              </Typography>
                            </Box>
                          );
                        })}
                      </Box>
                    </Box>
                  );
                })}
              </Box>
            )}
          </Paper>
        </Grid>
      </Grid>
    </Box>
  );
};

export default MITREMatrix;