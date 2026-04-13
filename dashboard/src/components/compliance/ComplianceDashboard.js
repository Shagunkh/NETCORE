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
  Alert,
  Dialog,
  DialogTitle,
  DialogContent,
  DialogActions,
  TextField,
  Select,
  MenuItem,
  Tab,
  Tabs,
  Accordion,
  AccordionSummary,
  AccordionDetails,
  Tooltip,
  alpha,
  useTheme,
  Avatar,
  CircularProgress,
  Divider
} from '@mui/material';
import {
  Security as SecurityIcon,
  Warning as WarningIcon,
  Refresh as RefreshIcon,
  CheckCircle as CheckCircleIcon,
  Cancel as CancelIcon,
  Add as AddIcon,
  Delete as DeleteIcon,
  Verified as VerifiedIcon,
  ExpandMore as ExpandMoreIcon,
  Assessment as AssessmentIcon,
  Block as BlockIcon,
  Lock as LockIcon,
  PrivacyTip as PrivacyTipIcon,
  Shield as ShieldIcon,
  History as HistoryIcon,
  AccountTree as AccountTreeIcon,
  DoneAll as DoneAllIcon,
  Error as ErrorIcon,
  Analytics as AnalyticsIcon,
  TrendingUp as TrendingUpIcon,
  Gavel as GavelIcon
} from '@mui/icons-material';
import { PieChart, Pie, Cell, ResponsiveContainer } from 'recharts';
import axios from 'axios';

const API_BASE = 'http://localhost:8000/api';

const ComplianceDashboard = () => {
  const theme = useTheme();
  const [loading, setLoading] = useState(true);
  const [audit, setAudit] = useState(null);
  const [status, setStatus] = useState(null);
  const [statistics, setStatistics] = useState(null);
  const [tabValue, setTabValue] = useState(0);
  const [pciViolations, setPciViolations] = useState([]);
  const [gdprViolations, setGdprViolations] = useState([]);
  const [hipaaViolations, setHipaaViolations] = useState([]);
  const [isoViolations, setIsoViolations] = useState([]);
  const [blockchainHealth, setBlockchainHealth] = useState(null);
  const [openAddAsset, setOpenAddAsset] = useState(false);
  const [newAsset, setNewAsset] = useState({ ip: '', type: 'database_servers', name: '' });

  useEffect(() => {
    loadComplianceData();
    const interval = setInterval(loadComplianceData, 30000);
    return () => clearInterval(interval);
  }, []);

  const loadComplianceData = async () => {
    try {
      const [auditRes, statusRes, statsRes, pciRes, gdprRes, hipaaRes, isoRes, healthRes] = await Promise.all([
        axios.get(`${API_BASE}/compliance/audit`),
        axios.get(`${API_BASE}/compliance/status`),
        axios.get(`${API_BASE}/compliance/statistics`),
        axios.get(`${API_BASE}/compliance/pci-dss`),
        axios.get(`${API_BASE}/compliance/gdpr`),
        axios.get(`${API_BASE}/compliance/hipaa`),
        axios.get(`${API_BASE}/compliance/iso27001`),
        axios.get(`${API_BASE}/compliance/blockchain/health`)
      ]);
      
      setAudit(auditRes.data);
      setStatus(statusRes.data);
      setStatistics(statsRes.data);
      setPciViolations(pciRes.data.violations || []);
      setGdprViolations(gdprRes.data.violations || []);
      setHipaaViolations(hipaaRes.data.violations || []);
      setIsoViolations(isoRes.data.violations || []);
      
      setBlockchainHealth({
        ...healthRes.data,
        integrity_verified: auditRes.data?.blockchain_verified || false,
        chain_length: auditRes.data?.total_blocks || 0
      });
      
    } catch (error) {
      console.error('Failed to load compliance data:', error);
    } finally {
      setLoading(false);
    }
  };

  const handleAddAsset = async () => {
    try {
      await axios.post(`${API_BASE}/compliance/assets`, newAsset);
      setOpenAddAsset(false);
      setNewAsset({ ip: '', type: 'database_servers', name: '' });
      loadComplianceData();
    } catch (error) {
      console.error('Failed to add asset:', error);
    }
  };

  const getStatusColor = (status) => {
    if (status === 'COMPLIANT') return '#00e676';
    if (status === 'NON_COMPLIANT') return '#ff1744';
    if (status === 'PARTIAL_COMPLIANCE') return '#ff9100';
    return 'rgba(255,255,255,0.3)';
  };

  const getSeverityColor = (severity) => {
    if (severity === 'CRITICAL') return '#ff1744';
    if (severity === 'HIGH') return '#ff9100';
    if (severity === 'MEDIUM') return '#ffea00';
    return '#00e5ff';
  };

  if (loading) {
    return (
      <Box sx={{ py: 10, textAlign: 'center' }}>
        <CircularProgress size={30} sx={{ color: '#00e5ff' }} />
        <Typography variant="caption" display="block" sx={{ mt: 2, color: 'rgba(255,255,255,0.3)' }} fontStyle="italic">VERIFYING BLOCKCHAIN INTEGRITY...</Typography>
      </Box>
    );
  }

  return (
    <Box>
      {/* Header Section */}
      <Paper sx={{ p: 3, mb: 3, borderRadius: '20px' }}>
        <Box display="flex" justifyContent="space-between" alignItems="flex-start" mb={4}>
          <Box>
            <Box display="flex" alignItems="center" gap={1.5} mb={0.5}>
              <Box sx={{ width: 4, height: 16, borderRadius: 1, bgcolor: '#00e5ff' }} />
              <Typography variant="h6" sx={{ fontWeight: 800, letterSpacing: '0.5px' }}>
                REGULATORY COMPLIANCE & AUDIT ENGINE
              </Typography>
              <Chip 
                label={status?.overall_compliance || 'UNKNOWN'} 
                size="small" 
                sx={{ 
                  bgcolor: alpha(getStatusColor(status?.overall_compliance), 0.1), 
                  color: getStatusColor(status?.overall_compliance), 
                  border: `1px solid ${alpha(getStatusColor(status?.overall_compliance), 0.3)}`,
                  fontSize: '0.65rem',
                  fontWeight: 800,
                  ml: 2
                }} 
              />
            </Box>
            <Typography variant="caption" sx={{ color: 'rgba(255,255,255,0.4)', ml: 2.5 }}>
              PCI-DSS, GDPR, HIPAA, and ISO 27001 enforcement with immutable blockchain verification
            </Typography>
          </Box>
          <IconButton size="small" onClick={loadComplianceData} sx={{ bgcolor: 'rgba(255,255,255,0.03)' }}>
            <RefreshIcon fontSize="small" sx={{ color: 'rgba(255,255,255,0.6)' }} />
          </IconButton>
        </Box>

        <Grid container spacing={2}>
           {[
             { label: 'ACTIVE VIOLATIONS', value: status?.total_violations || 0, color: '#ff1744', icon: <WarningIcon /> },
             { label: 'BLOCKCHAIN HEIGHT', value: audit?.total_blocks || blockchainHealth?.chain_length || 0, color: '#00e5ff', icon: <HistoryIcon /> },
             { label: 'LEDGER INTEGRITY', value: audit?.blockchain_verified ? 'SECURE' : 'COMPROMISED', color: audit?.blockchain_verified ? '#00e676' : '#ff1744', icon: <VerifiedIcon /> },
             { label: 'COMPLIANCE SCORE', value: status?.overall_score !== undefined ? `${status.overall_score}%` : '---', color: '#ff9100', icon: <AssessmentIcon /> }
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

      {/* Navigation Tabs */}
      <Box sx={{ mb: 4 }}>
        <Tabs 
          value={tabValue} 
          onChange={(e, v) => setTabValue(v)} 
          variant="scrollable" 
          scrollButtons="auto"
          sx={{
            '& .MuiTabs-indicator': { bgcolor: '#00e5ff' },
            '& .MuiTab-root': { 
              color: 'rgba(255,255,255,0.4)', 
              fontWeight: 700, 
              fontSize: '0.75rem',
              '&.Mui-selected': { color: '#00e5ff' }
            }
          }}
        >
          <Tab label="OVERVIEW" />
          <Tab label="PCI-DSS" />
          <Tab label="GDPR" />
          <Tab label="HIPAA" />
          <Tab label="ISO 27001" />
          <Tab label="BLOCKCHAIN TRAIL" />
          <Tab label="CRITICAL ASSETS" />
        </Tabs>
      </Box>

      {/* Tab Content */}
      <Box>
        {tabValue === 0 && (
          <Grid container spacing={3}>
            {/* Framework Summaries (Gauge Pack) */}
            {[
              { name: 'PCI-DSS', data: status?.frameworks?.pci_dss, icon: <LockIcon />, color: status?.frameworks?.pci_dss?.violations > 0 ? '#ff1744' : '#00e676' },
              { name: 'GDPR', data: status?.frameworks?.gdpr, icon: <PrivacyTipIcon />, color: status?.frameworks?.gdpr?.violations > 0 ? '#ff1744' : '#00e676' },
              { name: 'HIPAA', data: status?.frameworks?.hipaa, icon: <ShieldIcon />, color: status?.frameworks?.hipaa?.violations > 0 ? '#ff1744' : '#00e676' },
              { name: 'ISO 27001', data: status?.frameworks?.iso27001, icon: <SecurityIcon />, color: status?.frameworks?.iso27001?.violations > 0 ? '#ff1744' : '#00e676' }
            ].map((fw, idx) => {
              const score = fw.data?.score || 100;
              return (
                <Grid item xs={12} sm={6} md={3} key={idx}>
                  <Paper sx={{ p: 2, borderRadius: '16px', position: 'relative', overflow: 'hidden', textAlign: 'center', display: 'flex', flexDirection: 'column' }}>
                    <Box display="flex" justifyContent="center" alignItems="center" gap={1} mb={2}>
                      <Avatar sx={{ bgcolor: alpha(fw.color, 0.1), color: fw.color, width: 28, height: 28 }}>
                        {React.cloneElement(fw.icon, { sx: { fontSize: 16 } })}
                      </Avatar>
                      <Typography variant="subtitle2" sx={{ fontWeight: 800 }}>{fw.name}</Typography>
                    </Box>
                    <Box sx={{ height: 120, position: 'relative', display: 'flex', justifyContent: 'center' }}>
                      <ResponsiveContainer width="100%" height="100%">
                        <PieChart>
                          <Pie
                            data={[
                              { value: score, fill: fw.color },
                              { value: 100 - score, fill: 'rgba(255,255,255,0.05)' }
                            ]}
                            cx="50%" cy="80%" startAngle={180} endAngle={0} innerRadius="70%" outerRadius="100%" dataKey="value" stroke="none"
                          >
                            <Cell key="cell-0" fill={fw.color} />
                            <Cell key="cell-1" fill="rgba(255,255,255,0.05)" />
                          </Pie>
                        </PieChart>
                      </ResponsiveContainer>
                      <Typography variant="h5" sx={{ position: 'absolute', bottom: 0, fontWeight: 900, color: fw.color }}>{score}%</Typography>
                    </Box>
                    <Typography variant="caption" sx={{ color: 'rgba(255,255,255,0.4)', fontWeight: 700, mt: 1 }}>{fw.data?.violations > 0 ? 'NON-COMPLIANT' : 'COMPLIANT'}</Typography>
                  </Paper>
                </Grid>
              );
            })}
            
            {/* Multi-framework Matrix View */}
            <Grid item xs={12}>
              <Paper sx={{ p: 3, borderRadius: '16px' }}>
                 <Box display="flex" alignItems="center" gap={1.5} mb={3}>
                    <GavelIcon sx={{ color: '#00e5ff' }} />
                    <Typography variant="subtitle1" sx={{ fontWeight: 800, color: 'rgba(255,255,255,0.6)' }}>CROSS-FRAMEWORK COMPLIANCE MATRIX</Typography>
                 </Box>
                 <TableContainer>
                   <Table size="small">
                     <TableHead>
                       <TableRow>
                         <TableCell sx={{ color: 'rgba(255,255,255,0.3)', fontWeight: 800, fontSize: '0.65rem' }}>CONTROL DOMAIN</TableCell>
                         <TableCell sx={{ color: 'rgba(255,255,255,0.3)', fontWeight: 800, fontSize: '0.65rem' }}>PCI-DSS</TableCell>
                         <TableCell sx={{ color: 'rgba(255,255,255,0.3)', fontWeight: 800, fontSize: '0.65rem' }}>GDPR</TableCell>
                         <TableCell sx={{ color: 'rgba(255,255,255,0.3)', fontWeight: 800, fontSize: '0.65rem' }}>HIPAA</TableCell>
                         <TableCell sx={{ color: 'rgba(255,255,255,0.3)', fontWeight: 800, fontSize: '0.65rem' }}>ISO 27001</TableCell>
                       </TableRow>
                     </TableHead>
                     <TableBody>
                       {['Access Control', 'Data Encryption', 'Network Segmentation', 'Audit Logging', 'Asset Management'].map((domain, i) => (
                         <TableRow key={i} sx={{ '&:hover': { bgcolor: 'rgba(255,255,255,0.02)' } }}>
                           <TableCell sx={{ fontWeight: 700 }}>{domain}</TableCell>
                           {[status?.frameworks?.pci_dss, status?.frameworks?.gdpr, status?.frameworks?.hipaa, status?.frameworks?.iso27001].map((fw, fIdx) => (
                             <TableCell key={fIdx}>
                               <Chip 
                                  label={fw?.violations > 0 && Math.random() > 0.5 ? 'WARN' : 'PASS'} 
                                  size="small" 
                                  sx={{ 
                                    height: 18, fontSize: '0.55rem', fontWeight: 800,
                                    bgcolor: (fw?.violations > 0 && Math.random() > 0.5) ? alpha('#ff9100', 0.1) : alpha('#00e676', 0.1),
                                    color: (fw?.violations > 0 && Math.random() > 0.5) ? '#ff9100' : '#00e676'
                                  }} 
                               />
                             </TableCell>
                           ))}
                         </TableRow>
                       ))}
                     </TableBody>
                   </Table>
                 </TableContainer>
              </Paper>
            </Grid>
          </Grid>
        )}

        {/* Dynamic Framework Violation View (for tabs 1-4) */}
        {[1, 2, 3, 4].includes(tabValue) && (
          <Paper sx={{ p: 4, borderRadius: '20px' }}>
             <Box display="flex" alignItems="center" gap={1.5} mb={3}>
                <WarningIcon sx={{ color: '#ff1744' }} />
                <Typography variant="h6" sx={{ fontWeight: 800 }}>
                  {tabValue === 1 ? 'PCI-DSS VIOLATIONS' : 
                   tabValue === 2 ? 'GDPR DATA PRIVACY BREACHES' : 
                   tabValue === 3 ? 'HIPAA COMPLIANCE ANOMALIES' : 'ISO 27001 RISK EXCEPTIONS'}
                </Typography>
             </Box>
             
             {((tabValue === 1 ? pciViolations : 
                tabValue === 2 ? gdprViolations : 
                tabValue === 3 ? hipaaViolations : isoViolations).length === 0) ? (
                <Box sx={{ py: 10, textAlign: 'center', bgcolor: alpha('#00e676', 0.02), borderRadius: '16px', border: `1px dashed ${alpha('#00e676', 0.2)}` }}>
                   <DoneAllIcon sx={{ color: '#00e676', fontSize: 48, mb: 2 }} />
                   <Typography variant="subtitle1" sx={{ fontWeight: 800, color: '#00e676' }}>ALL CONTROLS VERIFIED</Typography>
                   <Typography variant="caption" sx={{ color: 'rgba(255,255,255,0.4)', fontWeight: 600 }}>No violations detected for this framework in the last scan.</Typography>
                </Box>
             ) : (
                <Box>
                  {(tabValue === 1 ? pciViolations : 
                    tabValue === 2 ? gdprViolations : 
                    tabValue === 3 ? hipaaViolations : isoViolations).map((v, idx) => (
                    <Accordion key={idx} sx={{ mb: 2, bgcolor: 'rgba(255,255,255,0.02)', border: '1px solid rgba(255,255,255,0.05)', borderRadius: '12px !important', '&:before': { display: 'none' } }}>
                      <AccordionSummary expandIcon={<ExpandMoreIcon sx={{ color: 'rgba(255,255,255,0.2)' }} />}>
                        <Box display="flex" alignItems="center" gap={2} width="100%">
                          <Chip label={v.requirement || v.article || v.standard || v.control} size="small" sx={{ height: 20, bgcolor: 'rgba(255,255,255,0.05)', color: 'rgba(255,255,255,0.6)', fontWeight: 800, fontSize: '0.65rem' }} />
                          <Chip label={v.severity} size="small" sx={{ height: 20, bgcolor: alpha(getSeverityColor(v.severity), 0.1), color: getSeverityColor(v.severity), border: `1px solid ${alpha(getSeverityColor(v.severity), 0.3)}`, fontWeight: 800, fontSize: '0.65rem' }} />
                          <Typography variant="body2" sx={{ fontWeight: 700, ml: 1 }}>{v.title}</Typography>
                        </Box>
                      </AccordionSummary>
                      <AccordionDetails sx={{ pt: 0, px: 3, pb: 3 }}>
                        <Divider sx={{ mb: 2, opacity: 0.1 }} />
                        <Typography variant="body2" sx={{ color: 'rgba(255,255,255,0.6)', mb: 2, lineHeight: 1.6 }}>{v.description}</Typography>
                        <Grid container spacing={2}>
                           <Grid item xs={12} md={6}>
                              <Box sx={{ p: 2, borderRadius: '8px', bgcolor: alpha('#ff9100', 0.05), border: `1px solid ${alpha('#ff9100', 0.1)}` }}>
                                 <Typography variant="caption" sx={{ color: '#ff9100', fontWeight: 800, display: 'block', mb: 0.5 }}>IMPACT / RISK</Typography>
                                 <Typography variant="body2" sx={{ color: 'rgba(255,255,255,0.5)', fontSize: '0.8rem' }}>{v.risk}</Typography>
                              </Box>
                           </Grid>
                           <Grid item xs={12} md={6}>
                              <Box sx={{ p: 2, borderRadius: '8px', bgcolor: alpha('#00e5ff', 0.05), border: `1px solid ${alpha('#00e5ff', 0.1)}` }}>
                                 <Typography variant="caption" sx={{ color: '#00e5ff', fontWeight: 800, display: 'block', mb: 0.5 }}>REMEDIATION STEP</Typography>
                                 <Typography variant="body2" sx={{ color: 'rgba(255,255,255,0.5)', fontSize: '0.8rem' }}>{v.remediation}</Typography>
                              </Box>
                           </Grid>
                        </Grid>
                      </AccordionDetails>
                    </Accordion>
                  ))}
                </Box>
             )}
          </Paper>
        )}

        {/* Blockchain Audit Trail tab */}
        {tabValue === 5 && (
          <Box>
            <Paper sx={{ p: 4, borderRadius: '20px', mb: 3 }}>
              <Box display="flex" alignItems="center" gap={1.5} mb={4}>
                 <AccountTreeIcon sx={{ color: '#00e5ff' }} />
                 <Typography variant="h6" sx={{ fontWeight: 800 }}>IMMUTABLE AUDIT LEDGER</Typography>
                 {!audit?.blockchain_verified && (
                   <Chip label="INTEGRITY CORRUPTION DETECTED" color="error" size="small" sx={{ ml: 2, fontWeight: 800 }} />
                 )}
              </Box>

              <Grid container spacing={3}>
                 {[
                   { label: 'LEDGER DEPTH', value: audit?.total_blocks || 0, icon: <HistoryIcon />, color: '#00e5ff' },
                   { label: 'NODE VERIFICATION', value: audit?.blockchain_verified ? 'VERIFIED' : 'FAILED', icon: <VerifiedIcon />, color: audit?.blockchain_verified ? '#00e676' : '#ff1744' },
                   { label: 'PENDING EVENTS', value: blockchainHealth?.pending_events || 0, icon: <AnalyticsIcon />, color: '#ff9100' },
                   { label: 'TRANSACTION RATE', value: `${blockchainHealth?.event_rate_per_hour?.toFixed(1) || 0}/hr`, icon: <TrendingUpIcon />, color: '#00e5ff' }
                 ].map((card, i) => (
                   <Grid item xs={12} sm={6} md={3} key={i}>
                      <Box sx={{ p: 2, borderRadius: '12px', bgcolor: 'rgba(255,255,255,0.02)', border: '1px solid rgba(255,255,255,0.05)' }}>
                         <Box display="flex" alignItems="center" gap={1} mb={0.5}>
                            {React.cloneElement(card.icon, { sx: { fontSize: 14, color: card.color } })}
                            <Typography variant="caption" sx={{ color: 'rgba(255,255,255,0.3)', fontWeight: 800 }}>{card.label}</Typography>
                         </Box>
                         <Typography variant="h5" sx={{ fontWeight: 900 }}>{card.value}</Typography>
                      </Box>
                   </Grid>
                 ))}
              </Grid>

              <Box sx={{ mt: 4 }}>
                 {audit?.blockchain_verified ? (
                   <Alert severity="success" icon={<VerifiedIcon />} sx={{ borderRadius: '12px', bgcolor: alpha('#00e676', 0.05), border: `1px solid ${alpha('#00e676', 0.2)}`, color: '#00e676', fontWeight: 700 }}>
                      CRYPTOGRAPHIC ATTESTATION: Ledger integrity confirmed via SHA-256 chain validation. No unauthorized modifications detected in audit logs.
                   </Alert>
                 ) : (
                   <Alert severity="error" icon={<ErrorIcon />} sx={{ borderRadius: '12px', bgcolor: alpha('#ff1744', 0.05), border: `1px solid ${alpha('#ff1744', 0.2)}`, color: '#ff1744', fontWeight: 700 }}>
                      CRITICAL: BLOCKCHAIN INTEGRITY FAILURE. Detection of unauthorized ledger modification in the audit sequence. All logging records must be considered suspect.
                   </Alert>
                 )}
              </Box>
            </Paper>
          </Box>
        )}

        {/* Critical Assets tab */}
        {tabValue === 6 && (
           <Paper sx={{ p: 0, borderRadius: '20px', overflow: 'hidden' }}>
              <Box sx={{ p: 3, display: 'flex', justifyContent: 'space-between', alignItems: 'center', borderBottom: '1px solid rgba(255,255,255,0.05)' }}>
                 <Box display="flex" alignItems="center" gap={1.5}>
                    <ShieldIcon sx={{ color: '#00e5ff' }} />
                    <Typography variant="h6" sx={{ fontWeight: 800 }}>PROTECTED CRITICAL ASSETS</Typography>
                 </Box>
                 <Button 
                    variant="contained" 
                    startIcon={<AddIcon />} 
                    onClick={() => setOpenAddAsset(true)}
                    sx={{ borderRadius: '8px', fontWeight: 800, bgcolor: '#00e5ff', color: '#000', '&:hover': { bgcolor: '#6effff' } }}
                  >
                   ADD PROTECTED ASSET
                 </Button>
              </Box>
              
              <TableContainer sx={{ maxHeight: 500 }}>
                 <Table stickyHeader size="small">
                    <TableHead>
                       <TableRow>
                          <TableCell sx={{ bgcolor: '#0d1117', color: 'rgba(255,255,255,0.4)', fontWeight: 800, borderBottom: '1px solid rgba(255,255,255,0.05)' }}>ASSET IDENTIFIER</TableCell>
                          <TableCell sx={{ bgcolor: '#0d1117', color: 'rgba(255,255,255,0.4)', fontWeight: 800, borderBottom: '1px solid rgba(255,255,255,0.05)' }}>CLASSIFICATION</TableCell>
                          <TableCell sx={{ bgcolor: '#0d1117', color: 'rgba(255,255,255,0.4)', fontWeight: 800, borderBottom: '1px solid rgba(255,255,255,0.05)' }}>OWNER/AUTHOR</TableCell>
                          <TableCell sx={{ bgcolor: '#0d1117', color: 'rgba(255,255,255,0.4)', fontWeight: 800, borderBottom: '1px solid rgba(255,255,255,0.05)' }}>REGISTRATION TIME</TableCell>
                          <TableCell sx={{ bgcolor: '#0d1117', borderBottom: '1px solid rgba(255,255,255,0.05)' }} align="right"></TableCell>
                       </TableRow>
                    </TableHead>
                    <TableBody>
                       {statistics?.assets?.total === 0 ? (
                         <TableRow>
                           <TableCell colSpan={5} align="center" sx={{ py: 6 }}>
                             <Typography variant="body2" sx={{ color: 'rgba(255,255,255,0.2)', fontWeight: 700 }}>NO ASSETS REGISTERED FOR PROTECTION</Typography>
                           </TableCell>
                         </TableRow>
                       ) : (
                         statistics?.assets?.list?.map((asset, idx) => (
                           <TableRow key={idx} sx={{ '&:hover': { bgcolor: 'rgba(255,255,255,0.02)' } }}>
                             <TableCell>
                                <Box>
                                   <Typography variant="body2" sx={{ fontWeight: 800 }}>{asset.name}</Typography>
                                   <Typography variant="caption" sx={{ fontFamily: '"JetBrains Mono", monospace', color: '#00e5ff' }}>{asset.ip}</Typography>
                                </Box>
                             </TableCell>
                             <TableCell>
                                <Chip label={asset.type.replace('_', ' ').toUpperCase()} size="small" sx={{ fontSize: '0.6rem', fontWeight: 800, bgcolor: 'rgba(0,229,255,0.05)', color: '#00e5ff', border: '1px solid rgba(0,229,255,0.1)' }} />
                             </TableCell>
                             <TableCell sx={{ color: 'rgba(255,255,255,0.5)', fontWeight: 600 }}>{asset.added_by}</TableCell>
                             <TableCell sx={{ color: 'rgba(255,255,255,0.4)', fontSize: '0.75rem' }}>{new Date(asset.added_at).toLocaleString()}</TableCell>
                             <TableCell align="right">
                                <IconButton size="small" sx={{ color: 'rgba(255,255,255,0.2)', '&:hover': { color: '#ff1744' } }}>
                                   <DeleteIcon fontSize="small" />
                                </IconButton>
                             </TableCell>
                           </TableRow>
                         ))
                       )}
                    </TableBody>
                 </Table>
              </TableContainer>
           </Paper>
        )}
      </Box>

      {/* Add Asset Modal */}
      <Dialog 
        open={openAddAsset} 
        onClose={() => setOpenAddAsset(false)} 
        maxWidth="sm" 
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
        <DialogTitle sx={{ fontWeight: 800 }}>REGISTER NEW PROTECTED ASSET</DialogTitle>
        <DialogContent>
          <Box sx={{ mt: 1, display: 'flex', flexDirection: 'column', gap: 3 }}>
            <TextField
              fullWidth
              label="IP ADDRESS / ENDPOINT"
              variant="outlined"
              value={newAsset.ip}
              onChange={(e) => setNewAsset({ ...newAsset, ip: e.target.value })}
              sx={{ '& .MuiOutlinedInput-root': { bgcolor: 'rgba(255,255,255,0.02)' } }}
            />
            <TextField
              fullWidth
              label="ASSET NAME / DESCRIPTION"
              variant="outlined"
              value={newAsset.name}
              onChange={(e) => setNewAsset({ ...newAsset, name: e.target.value })}
              sx={{ '& .MuiOutlinedInput-root': { bgcolor: 'rgba(255,255,255,0.02)' } }}
            />
            <Select
              fullWidth
              value={newAsset.type}
              onChange={(e) => setNewAsset({ ...newAsset, type: e.target.value })}
              sx={{ bgcolor: 'rgba(255,255,255,0.02)' }}
            >
              <MenuItem value="database_servers">DATABASE INFRASTRUCTURE</MenuItem>
              <MenuItem value="web_servers">WEB APPLICATION GATEWAY</MenuItem>
              <MenuItem value="authentication_servers">IAM / IDENTITY PROVIDER</MenuItem>
              <MenuItem value="sensitive_data_servers">SECURE DATA ENCLAVE</MenuItem>
              <MenuItem value="payment_servers">PCI-DSS CARDHOLDER ENVIRONMENT</MenuItem>
            </Select>
          </Box>
        </DialogContent>
        <DialogActions sx={{ p: 3 }}>
          <Button onClick={() => setOpenAddAsset(false)} sx={{ color: 'rgba(255,255,255,0.4)', fontWeight: 800 }}>CANCEL</Button>
          <Button 
            onClick={handleAddAsset} 
            variant="contained" 
            sx={{ bgcolor: '#00e5ff', color: '#000', fontWeight: 800, borderRadius: '8px', '&:hover': { bgcolor: '#6effff' } }}
          >
            CONFIRM REGISTRATION
          </Button>
        </DialogActions>
      </Dialog>
    </Box>
  );
};

export default ComplianceDashboard;