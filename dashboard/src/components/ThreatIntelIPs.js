import React, { useState, useEffect } from 'react';
import {
  Paper,
  Typography,
  List,
  ListItem,
  ListItemText,
  ListItemIcon,
  ListItemButton,
  Chip,
  Box,
  LinearProgress,
  Tooltip,
  IconButton,
  CircularProgress,
  Alert,
  Snackbar,
  Dialog,
  DialogTitle,
  DialogContent,
  DialogActions,
  Button,
  Grid,
  Divider,
  alpha,
  useTheme,
  Avatar,
  Badge
} from '@mui/material';
import {
  Public as PublicIcon,
  Warning as WarningIcon,
  Error as ErrorIcon,
  Info as InfoIcon,
  Refresh as RefreshIcon,
  Security as SecurityIcon,
  CheckCircle as CheckCircleIcon,
  Close as CloseIcon,
  OpenInNew as OpenInNewIcon,
  Flag as FlagIcon,
  BugReport as BugIcon,
  Shield as ShieldIcon,
  Timeline as TimelineIcon,
  Language as LanguageIcon,
  ChevronRight as ChevronRightIcon,
  VerifiedUser as VerifiedIcon,
  GppMaybe as GppMaybeIcon,
  AccountTree as FlowIcon,
  TrackChanges as RadarIcon
} from '@mui/icons-material';
import {
  Radar, RadarChart, PolarGrid, PolarAngleAxis, PolarRadiusAxis, ResponsiveContainer, Tooltip as RechartsTooltip
} from 'recharts';
import { getEnrichedIPs, checkIPThreat } from '../services/api';

const ThreatIntelIPs = () => {
  const theme = useTheme();
  const [ips, setIps] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [lastUpdated, setLastUpdated] = useState(null);
  const [snackbar, setSnackbar] = useState({ open: false, message: '' });
  
  const [selectedIP, setSelectedIP] = useState(null);
  const [dialogOpen, setDialogOpen] = useState(false);
  const [ipDetails, setIpDetails] = useState(null);
  const [detailsLoading, setDetailsLoading] = useState(false);

  useEffect(() => {
    loadEnrichedIPs();
    const interval = setInterval(loadEnrichedIPs, 60000);
    return () => clearInterval(interval);
  }, []);

  const loadEnrichedIPs = async () => {
    try {
      setLoading(true);
      const response = await getEnrichedIPs(20);
      setIps(response.data || []);
      setError(null);
      setLastUpdated(new Date());
    } catch (error) {
      console.error('Failed to load enriched IPs:', error);
      setError(error.message);
    } finally {
      setLoading(false);
    }
  };

  const handleIPClick = async (ip) => {
    setSelectedIP(ip);
    setDialogOpen(true);
    setDetailsLoading(true);
    try {
      const response = await checkIPThreat(ip);
      setIpDetails(response.data);
    } catch (error) {
      setIpDetails({ error: 'Failed to load details' });
    } finally {
      setDetailsLoading(false);
    }
  };

  const getFlagEmoji = (countryCode) => {
    if (!countryCode) return '🌐';
    const codePoints = countryCode.toUpperCase().split('').map(char => 127397 + char.charCodeAt());
    return String.fromCodePoint(...codePoints);
  };

  const getVTColor = (malicious) => {
    if (malicious >= 10) return '#ff1744';
    if (malicious >= 5) return '#ff9100';
    if (malicious >= 1) return '#00e5ff';
    return '#00e676';
  };

  return (
    <Box>
      <Paper sx={{ 
        p: 3, 
        borderRadius: '20px',
        mb: 3
      }}>
        <Box display="flex" justifyContent="space-between" alignItems="flex-start" mb={3}>
          <Box>
            <Box display="flex" alignItems="center" gap={1.5} mb={0.5}>
              <Box sx={{ width: 4, height: 16, borderRadius: 1, bgcolor: '#ff9100' }} />
              <Typography variant="h6" sx={{ fontWeight: 800, letterSpacing: '0.5px' }}>
                THREAT INTELLIGENCE REPOSITORY
              </Typography>
              <Badge 
                badgeContent={ips.length} 
                sx={{
                  '& .MuiBadge-badge': {
                    background: 'rgba(255, 145, 0, 0.1)',
                    color: '#ff9100',
                    border: '1px solid #ff9100',
                    fontWeight: 800,
                    fontSize: '0.65rem'
                  },
                  ml: 2
                }}
              />
            </Box>
            <Typography variant="caption" sx={{ color: 'rgba(255,255,255,0.4)', ml: 2.5 }}>
              Aggregated reputation data and VirusTotal enrichment analysis
            </Typography>
          </Box>
          <IconButton size="small" onClick={loadEnrichedIPs} sx={{ bgcolor: 'rgba(255,255,255,0.03)' }}>
            <RefreshIcon fontSize="small" sx={{ color: 'rgba(255,255,255,0.6)' }} />
          </IconButton>
        </Box>

        {loading && ips.length === 0 ? (
          <Box sx={{ py: 10, textAlign: 'center' }}>
            <CircularProgress size={30} sx={{ color: '#ff9100' }} />
          </Box>
        ) : (
          <Grid container spacing={3}>
            {/* Radar Chart Section */}
            <Grid item xs={12} md={6}>
              <Box sx={{ p: 2, height: 320, borderRadius: '12px', bgcolor: 'rgba(255,255,255,0.01)', border: '1px solid rgba(255,255,255,0.03)' }}>
                <Typography variant="caption" sx={{ color: 'rgba(255,255,255,0.4)', fontWeight: 800, mb: 2, display: 'flex', alignItems: 'center', gap: 1 }}>
                  <RadarIcon fontSize="small" /> THREAT VECTOR DISTRIBUTION
                </Typography>
                <ResponsiveContainer width="100%" height="90%">
                  <RadarChart cx="50%" cy="50%" outerRadius="70%" data={[
                    { subject: 'Malware', A: ips.filter(ip => ip.vt && ip.vt.malicious > 5).length * 10, fullMark: 100 },
                    { subject: 'Phishing', A: ips.filter(ip => ip.vt && ip.vt.suspicious > 2).length * 15, fullMark: 100 },
                    { subject: 'C2 Node', A: ips.filter(ip => ip.vt && ip.vt.malicious > 10).length * 20, fullMark: 100 },
                    { subject: 'Spam', A: ips.filter(ip => ip.vt && ip.vt.suspicious > 0).length * 5, fullMark: 100 },
                    { subject: 'DDoS', A: ips.filter(ip => ip.count > 50).length * 8, fullMark: 100 },
                    { subject: 'Exploit', A: ips.filter(ip => ip.vt && ip.vt.malicious > 2).length * 12, fullMark: 100 },
                  ]}>
                    <PolarGrid stroke="rgba(255,255,255,0.1)" />
                    <PolarAngleAxis dataKey="subject" tick={{ fill: 'rgba(255,255,255,0.5)', fontSize: 10 }} />
                    <PolarRadiusAxis angle={30} domain={[0, 100]} tick={false} axisLine={false} />
                    <Radar name="Threat Presence" dataKey="A" stroke="#ff9100" fill="#ff9100" fillOpacity={0.3} />
                    <RechartsTooltip contentStyle={{ backgroundColor: '#101827', border: '1px solid rgba(255,255,255,0.1)' }} />
                  </RadarChart>
                </ResponsiveContainer>
              </Box>
            </Grid>

            {/* Simulated Sankey/Flow Diagram Section */}
            <Grid item xs={12} md={6}>
              <Box sx={{ p: 2, height: 320, borderRadius: '12px', bgcolor: 'rgba(255,255,255,0.01)', border: '1px solid rgba(255,255,255,0.03)', overflow: 'hidden' }}>
                <Typography variant="caption" sx={{ color: 'rgba(255,255,255,0.4)', fontWeight: 800, mb: 1, display: 'flex', alignItems: 'center', gap: 1 }}>
                  <FlowIcon fontSize="small" /> INTELLIGENCE FLOW
                </Typography>
                <Box sx={{ mt: 2, display: 'flex', flexDirection: 'column', gap: 1, maxHeight: 250, overflowY: 'auto', pr: 1,
                  '&::-webkit-scrollbar': { width: '4px' },
                  '&::-webkit-scrollbar-thumb': { backgroundColor: 'rgba(255,255,255,0.1)', borderRadius: '4px' }
                }}>
                  {ips.slice(0, 8).map((ip, index) => {
                    const threatColor = ip.vt ? getVTColor(ip.vt.malicious) : 'rgba(255,255,255,0.2)';
                    return (
                      <Box key={index} onClick={() => handleIPClick(ip.ip)} sx={{ 
                        position: 'relative', display: 'flex', alignItems: 'center', justifyContent: 'space-between', p: 1.5, 
                        bgcolor: 'rgba(255,255,255,0.02)', borderRadius: '8px', cursor: 'pointer',
                        '&:hover': { bgcolor: 'rgba(255,255,255,0.05)' }
                      }}>
                        <Box display="flex" flexDirection="column">
                          <Typography variant="caption" sx={{ color: threatColor, fontWeight: 800 }}>EXT NODE</Typography>
                          <Typography variant="body2" sx={{ fontFamily: 'monospace' }}>{ip.ip}</Typography>
                        </Box>
                        
                        {/* SVG Flow Line */}
                        <svg width="40%" height="20" style={{ position: 'absolute', left: '30%' }}>
                           <path d="M 0 10 Q 30 10 50 10 T 100 10" fill="transparent" stroke={alpha(threatColor, 0.5)} strokeWidth="2" strokeDasharray="4 2">
                              <animate attributeName="stroke-dashoffset" values="12;0" dur="0.5s" repeatCount="indefinite" />
                           </path>
                        </svg>

                        <Box display="flex" flexDirection="column" alignItems="flex-end">
                          <Typography variant="caption" sx={{ color: 'rgba(255,255,255,0.4)' }}>{ip.country_code || 'UNK'}</Typography>
                          <Chip label={ip.vt ? `${ip.vt.malicious} hits` : 'Unknown'} size="small" sx={{ height: 16, fontSize: '0.6rem', bgcolor: alpha(threatColor, 0.1), color: threatColor }} />
                        </Box>
                      </Box>
                    );
                  })}
                </Box>
              </Box>
            </Grid>
          </Grid>
        )}
      </Paper>

      {/* Report Dialog */}
      <Dialog 
        open={dialogOpen} 
        onClose={() => setDialogOpen(false)}
        maxWidth="md"
        fullWidth
        PaperProps={{
          sx: {
            borderRadius: '20px',
            bgcolor: '#0d1117',
            backgroundImage: 'radial-gradient(circle at 50% 0%, rgba(255, 145, 0, 0.05) 0%, transparent 100%)',
            border: '1px solid rgba(255, 255, 255, 0.05)'
          }
        }}
      >
        <DialogTitle sx={{ p: 3, borderBottom: '1px solid rgba(255,255,255,0.05)' }}>
          <Box display="flex" justifyContent="space-between" alignItems="center">
            <Box>
              <Typography variant="caption" sx={{ color: '#ff9100', fontWeight: 800, letterSpacing: '2px' }}>
                DEEP ENRICHMENT REPORT
              </Typography>
              <Typography variant="h5" sx={{ fontWeight: 800 }}>{selectedIP}</Typography>
            </Box>
            <IconButton onClick={() => setDialogOpen(false)} size="small" sx={{ color: 'rgba(255,255,255,0.2)' }}>
              <CloseIcon fontSize="small" />
            </IconButton>
          </Box>
        </DialogTitle>
        
        <DialogContent sx={{ p: 4 }}>
          {detailsLoading ? (
            <Box sx={{ py: 10, textAlign: 'center' }}>
              <CircularProgress size={30} sx={{ color: '#ff9100' }} />
              <Typography variant="caption" display="block" sx={{ mt: 2, color: 'rgba(255,255,255,0.3)' }}>CORRELATING THREAT ACTORS...</Typography>
            </Box>
          ) : ipDetails ? (
            <Grid container spacing={3}>
              <Grid item xs={12} md={6}>
                 <Box sx={{ p: 2, borderRadius: '12px', bgcolor: 'rgba(255,255,255,0.02)', border: '1px solid rgba(255,255,255,0.05)' }}>
                  <Typography variant="caption" sx={{ color: 'rgba(255,255,255,0.4)', fontWeight: 800 }}>ATTRIBUTION DATA</Typography>
                  <Box sx={{ mt: 2, display: 'flex', flexDirection: 'column', gap: 1.5 }}>
                    <Box display="flex" justifyContent="space-between">
                       <Typography variant="body2" color="rgba(255,255,255,0.6)">AS Node:</Typography>
                       <Typography variant="body2" fontWeight={700}>{ipDetails.as_owner || 'N/A'}</Typography>
                    </Box>
                    <Box display="flex" justifyContent="space-between">
                       <Typography variant="body2" color="rgba(255,255,255,0.6)">ASN:</Typography>
                       <Typography variant="body2" fontWeight={700}>AS{ipDetails.asn || '0000'}</Typography>
                    </Box>
                  </Box>
                </Box>
              </Grid>
              
              <Grid item xs={12} md={6}>
                <Box sx={{ p: 2, borderRadius: '12px', bgcolor: alpha(getVTColor(ipDetails.malicious), 0.05), border: `1px solid ${alpha(getVTColor(ipDetails.malicious), 0.1)}` }}>
                  <Typography variant="caption" sx={{ color: getVTColor(ipDetails.malicious), fontWeight: 800 }}>REPUTATION METRICS</Typography>
                  <Box display="flex" alignItems="center" gap={3} mt={2}>
                    <Box>
                      <Typography variant="h3" sx={{ color: getVTColor(ipDetails.malicious), fontWeight: 900 }}>{ipDetails.malicious}</Typography>
                      <Typography variant="caption">DETECTIONS</Typography>
                    </Box>
                    <Divider orientation="vertical" flexItem sx={{ opacity: 0.1 }} />
                    <Box display="flex" flexWrap="wrap" gap={1}>
                       <Chip label={`${ipDetails.suspicious || 0} SUSPICIOUS`} size="small" sx={{ fontSize: '0.65rem' }} />
                       <Chip label={`${ipDetails.harmless || 0} HARMLESS`} size="small" sx={{ fontSize: '0.65rem' }} />
                    </Box>
                  </Box>
                </Box>
              </Grid>

              {ipDetails.tags && (
                <Grid item xs={12}>
                  <Box display="flex" gap={1} flexWrap="wrap">
                    {ipDetails.tags.map((tag, i) => (
                      <Chip key={i} label={tag} variant="outlined" size="small" sx={{ color: 'rgba(255,255,255,0.4)', borderColor: 'rgba(255,255,255,0.05)' }} />
                    ))}
                  </Box>
                </Grid>
              )}
            </Grid>
          ) : (
             <Alert severity="error">No telemetry available for this node.</Alert>
          )}
        </DialogContent>
        
        <DialogActions sx={{ p: 3, borderTop: '1px solid rgba(255,255,255,0.05)' }}>
          <Button onClick={() => window.open(`https://www.virustotal.com/gui/ip-address/${selectedIP}`, '_blank')} color="primary" sx={{ fontWeight: 800 }}>OFFICIAL VT REPORT</Button>
          <Button onClick={() => setDialogOpen(false)} sx={{ color: 'rgba(255,255,255,0.4)' }}>CLOSE</Button>
        </DialogActions>
      </Dialog>
    </Box>
  );
};

export default ThreatIntelIPs;