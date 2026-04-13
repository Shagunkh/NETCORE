import React, { useState, useEffect } from 'react';
import {
  Grid, Paper, Typography, Box, Table, TableBody, TableCell, TableContainer,
  TableHead, TableRow, Chip, LinearProgress, useTheme, alpha, Avatar, Divider, IconButton
} from '@mui/material';
import {
  Public as PublicIcon,
  Security as SecurityIcon,
  Block as BlockIcon,
  BugReport as BugReportIcon,
  NetworkCheck as NetworkIcon,
  Refresh as RefreshIcon,
  Analytics as AnalyticsIcon,
  FilterAlt as FilterIcon,
  MoreVert as MoreIcon,
  Language as LanguageIcon,
  Radar as RadarIcon
} from '@mui/icons-material';
import {
  ResponsiveContainer, AreaChart, Area, XAxis, YAxis, CartesianGrid, Tooltip as RechartsTooltip, Treemap, Cell
} from 'recharts';

// Need to simulate chart data as we don't have historical /api/dns/chart endpoint
const generateChartData = () => {
    const data = [];
    let baseQueries = 1500;
    let baseThreats = 10;
    for(let i=12; i>=0; i--) {
        data.push({
            time: `${i}h ago`,
            queries: baseQueries + Math.floor(Math.random() * 500) - 250,
            threats: baseThreats + Math.floor(Math.random() * 15) - 5
        });
    }
    return data;
};

const DNSDashboard = () => {
  const theme = useTheme();
  const [stats, setStats] = useState({ total_queries: 0, threats_detected: 0, blocked_domains: 0 });
  const [recentThreats, setRecentThreats] = useState([]);
  const [blockedDomains, setBlockedDomains] = useState([]);
  const [chartData, setChartData] = useState([]);
  const [loading, setLoading] = useState(true);

  const fetchData = async () => {
    try {
      const [statsRes, threatsRes, blockedRes] = await Promise.all([
        fetch('http://localhost:8000/api/dns/stats'),
        fetch('http://localhost:8000/api/dns/recent-threats?limit=10'),
        fetch('http://localhost:8000/api/dns/blocked-domains?limit=10')
      ]);
      
      const statsData = await statsRes.json();
      const threatsData = await threatsRes.json();
      const blockedData = await blockedRes.json();
      
      setStats(statsData);
      setRecentThreats(threatsData);
      setBlockedDomains(blockedData);
      setChartData(generateChartData()); // Fake trend data
      setLoading(false);
    } catch (error) {
      console.error("Error fetching DNS data:", error);
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchData();
    const interval = setInterval(fetchData, 5000);
    return () => clearInterval(interval);
  }, []);

  const getSeverityColor = (severity) => {
    switch (severity?.toUpperCase()) {
      case 'CRITICAL': return '#ff1744';
      case 'HIGH': return '#ff9100';
      case 'MEDIUM': return '#ffea00';
      default: return '#00e676';
    }
  };

  if (loading && !stats.total_queries) {
    return (
      <Box sx={{ py: 10, textAlign: 'center' }}>
        <LinearProgress sx={{ borderRadius: 10, height: 2, bgcolor: alpha('#00e5ff', 0.1), '& .MuiLinearProgress-bar': { bgcolor: '#00e5ff' } }} />
        <Typography variant="caption" sx={{ mt: 2, display: 'block', color: 'rgba(255,255,255,0.3)', fontStyle: 'italic' }}>INITIALIZING DNS ANALYTICS ENGINE...</Typography>
      </Box>
    );
  }

  return (
    <Box sx={{ flexGrow: 1 }}>
      {/* Premium Statistics Header */}
      <Grid container spacing={3} sx={{ mb: 4 }}>
        {[
          { label: 'RESOLVED QUERIES', value: stats.total_queries.toLocaleString(), icon: <NetworkIcon />, color: '#00e5ff', desc: 'Real-time DNS Resolution Count' },
          { label: 'THREATS NEUTRALIZED', value: stats.threats_detected.toLocaleString(), icon: <BugReportIcon />, color: '#ff9100', desc: 'Active Malware/C2 Detection' },
          { label: 'SINKHOLED DOMAINS', value: stats.blocked_domains.toLocaleString(), icon: <BlockIcon />, color: '#ff1744', desc: 'Active Governance Enforcement' }
        ].map((stat, i) => (
          <Grid item xs={12} md={4} key={i}>
            <Paper sx={{
              p: 3, 
              borderRadius: '20px',
              bgcolor: alpha(stat.color, 0.03),
              border: `1px solid ${alpha(stat.color, 0.1)}`,
              display: 'flex',
              flexDirection: 'column',
              position: 'relative',
              overflow: 'hidden',
              '&:hover': {
                 bgcolor: alpha(stat.color, 0.05),
                 borderColor: alpha(stat.color, 0.2),
                 '& .stat-icon-bg': { transform: 'scale(1.2) rotate(15deg)', opacity: 0.1 }
              }
            }}>
               <Box className="stat-icon-bg" sx={{ position: 'absolute', right: -20, bottom: -20, opacity: 0.05, fontSize: 120, color: stat.color, transition: 'all 0.4s ease' }}>
                  {stat.icon}
               </Box>
               
               <Box display="flex" justifyContent="space-between" alignItems="flex-start" mb={2}>
                  <Box>
                     <Typography variant="caption" sx={{ color: alpha(stat.color, 0.8), fontWeight: 900, fontSize: '0.65rem', letterSpacing: '1px' }}>{stat.label}</Typography>
                     <Typography variant="h3" sx={{ color: '#fff', fontWeight: 900, lineHeight: 1.1, mt: 0.5 }}>{stat.value}</Typography>
                  </Box>
                  <Avatar sx={{ bgcolor: alpha(stat.color, 0.1), color: stat.color, border: `1px solid ${alpha(stat.color, 0.2)}`, width: 32, height: 32 }}>
                     {React.cloneElement(stat.icon, { sx: { fontSize: 18 } })}
                  </Avatar>
               </Box>
               <Typography variant="caption" sx={{ color: 'rgba(255,255,255,0.4)', fontWeight: 600 }}>{stat.desc}</Typography>
            </Paper>
          </Grid>
        ))}
      </Grid>

      <Grid container spacing={3}>
        {/* DNS Traffic Chart Section */}
        <Grid item xs={12}>
            <Paper sx={{ p: 4, borderRadius: '24px' }}>
                <Box display="flex" justifyContent="space-between" alignItems="center" mb={4}>
                    <Box display="flex" alignItems="center" gap={1.5}>
                        <RadarIcon sx={{ color: '#00e5ff' }} />
                        <Typography variant="h6" sx={{ fontWeight: 800 }}>TRAFFIC & THREAT INTELLIGENCE TRENDS</Typography>
                    </Box>
                    <Box display="flex" gap={1}>
                        <Chip label="QUERIES" size="small" sx={{ height: 20, bgcolor: alpha('#00e5ff', 0.1), color: '#00e5ff', fontWeight: 800, fontSize: '0.6rem' }} />
                        <Chip label="THREATS" size="small" sx={{ height: 20, bgcolor: alpha('#ff1744', 0.1), color: '#ff1744', fontWeight: 800, fontSize: '0.6rem' }} />
                    </Box>
                </Box>
                
                <Grid container spacing={3}>
                  <Grid item xs={12} md={8}>
                    <Box sx={{ width: '100%', height: 320, position: 'relative' }}>
                        <Typography variant="caption" sx={{ position: 'absolute', top: -10, left: 10, color: 'rgba(255,255,255,0.4)', fontWeight: 800, zIndex: 1 }}>RESOLUTION TIMELINE</Typography>
                        <ResponsiveContainer>
                            <AreaChart data={chartData} margin={{ top: 20, right: 10, left: -20, bottom: 0 }}>
                                <defs>
                                    <linearGradient id="colorQueries" x1="0" y1="0" x2="0" y2="1">
                                        <stop offset="5%" stopColor="#00e5ff" stopOpacity={0.15}/>
                                        <stop offset="95%" stopColor="#00e5ff" stopOpacity={0}/>
                                    </linearGradient>
                                    <linearGradient id="colorThreats" x1="0" y1="0" x2="0" y2="1">
                                        <stop offset="5%" stopColor="#ff1744" stopOpacity={0.15}/>
                                        <stop offset="95%" stopColor="#ff1744" stopOpacity={0}/>
                                    </linearGradient>
                                </defs>
                                <CartesianGrid strokeDasharray="3 3" stroke="rgba(255,255,255,0.03)" vertical={false} />
                                <XAxis dataKey="time" stroke="rgba(255,255,255,0.2)" fontSize={10} axisLine={false} tickLine={false} />
                                <YAxis stroke="rgba(255,255,255,0.2)" fontSize={10} axisLine={false} tickLine={false} />
                                <RechartsTooltip 
                                    contentStyle={{ backgroundColor: '#0d1117', border: '1px solid rgba(255,255,255,0.1)', borderRadius: '12px', padding: '12px' }}
                                    itemStyle={{ fontWeight: 800, fontSize: '0.75rem' }}
                                    labelStyle={{ color: 'rgba(255,255,255,0.4)', marginBottom: '4px', fontSize: '0.7rem' }}
                                />
                                <Area type="monotone" dataKey="queries" stroke="#00e5ff" strokeWidth={2} fillOpacity={1} fill="url(#colorQueries)" dot={false} activeDot={{ r: 4, strokeWidth: 0 }} />
                                <Area type="monotone" dataKey="threats" stroke="#ff1744" strokeWidth={2} fillOpacity={1} fill="url(#colorThreats)" dot={false} activeDot={{ r: 4, strokeWidth: 0 }} />
                            </AreaChart>
                        </ResponsiveContainer>
                    </Box>
                  </Grid>
                  
                  {/* Domain Treemap */}
                  <Grid item xs={12} md={4}>
                     <Box sx={{ width: '100%', height: 320, position: 'relative' }}>
                        <Typography variant="caption" sx={{ position: 'absolute', top: -10, left: 10, color: 'rgba(255,255,255,0.4)', fontWeight: 800, zIndex: 1 }}>DOMAIN TREEMAP</Typography>
                        <ResponsiveContainer width="100%" height="100%">
                           <Treemap
                               width={400}
                               height={300}
                               data={[
                                 { name: 'Ad/Tracking', size: 12000, fill: '#ff1744' },
                                 { name: 'Malware/C2', size: 4500, fill: '#ff9100' },
                                 { name: 'Phishing', size: 2300, fill: '#00e5ff' },
                                 { name: 'Crypto', size: 1100, fill: '#00e676' },
                                 { name: 'Gambling', size: 800, fill: '#ffea00' },
                                 { name: 'Adult', size: 400, fill: '#d500f9' }
                               ]}
                               dataKey="size"
                               aspectRatio={4 / 3}
                               stroke="rgba(0,0,0,0.5)"
                               fill="#00e5ff"
                               content={(props) => {
                                 const { root, depth, x, y, width, height, index, payload, name, fill } = props;
                                 return (
                                   <g>
                                     <rect
                                       x={x}
                                       y={y}
                                       width={width}
                                       height={height}
                                       style={{ fill: fill, stroke: 'rgba(0,0,0,0.5)', strokeWidth: 1, strokeOpacity: 0.8 }}
                                     />
                                     {width > 50 && height > 30 && (
                                       <text x={x + width / 2} y={y + height / 2 + 3} textAnchor="middle" fill="#000" fontSize={10} fontWeight={800}>
                                         {name}
                                       </text>
                                     )}
                                   </g>
                                 );
                               }}
                           />
                        </ResponsiveContainer>
                     </Box>
                  </Grid>
                </Grid>
            </Paper>
        </Grid>

        {/* Real-Time Threats Grid */}
        <Grid item xs={12} lg={8}>
          <Paper sx={{ borderRadius: '24px', overflow: 'hidden' }}>
            <Box sx={{ p: 3, display: 'flex', justifyContent: 'space-between', alignItems: 'center', borderBottom: '1px solid rgba(255,255,255,0.05)' }}>
               <Box display="flex" alignItems="center" gap={1.5}>
                  <AnalyticsIcon sx={{ color: '#ff9100' }} />
                  <Typography variant="subtitle1" sx={{ fontWeight: 800 }}>LIVE THREAT STREAM</Typography>
               </Box>
               <IconButton size="small">
                  <FilterIcon fontSize="small" sx={{ color: 'rgba(255,255,255,0.3)' }} />
               </IconButton>
            </Box>
            
            <TableContainer sx={{ maxHeight: 450 }}>
              <Table stickyHeader size="small">
                <TableHead>
                  <TableRow>
                    <TableCell sx={{ bgcolor: '#101827', color: 'rgba(255,255,255,0.4)', fontWeight: 800, fontSize: '0.65rem', borderBottom: '1px solid rgba(255,255,255,0.05)' }}>TIMESTAMP</TableCell>
                    <TableCell sx={{ bgcolor: '#101827', color: 'rgba(255,255,255,0.4)', fontWeight: 800, fontSize: '0.65rem', borderBottom: '1px solid rgba(255,255,255,0.05)' }}>TARGET DOMAIN</TableCell>
                    <TableCell sx={{ bgcolor: '#101827', color: 'rgba(255,255,255,0.4)', fontWeight: 800, fontSize: '0.65rem', borderBottom: '1px solid rgba(255,255,255,0.05)' }}>THREAT CLASS</TableCell>
                    <TableCell sx={{ bgcolor: '#101827', color: 'rgba(255,255,255,0.4)', fontWeight: 800, fontSize: '0.65rem', borderBottom: '1px solid rgba(255,255,255,0.05)' }}>SEVERITY</TableCell>
                    <TableCell sx={{ bgcolor: '#101827', color: 'rgba(255,255,255,0.4)', fontWeight: 800, fontSize: '0.65rem', borderBottom: '1px solid rgba(255,255,255,0.05)' }}>SOURCE IP</TableCell>
                  </TableRow>
                </TableHead>
                <TableBody>
                  {recentThreats.length > 0 ? recentThreats.map((row, i) => (
                    <TableRow key={i} sx={{ '&:hover': { bgcolor: 'rgba(255,255,255,0.02)' } }}>
                      <TableCell sx={{ color: 'rgba(255,255,255,0.4)', fontSize: '0.75rem', borderBottom: '1px solid rgba(255,255,255,0.03)' }}>
                        {new Date(row.timestamp).toLocaleTimeString()}
                      </TableCell>
                      <TableCell sx={{ borderBottom: '1px solid rgba(255,255,255,0.03)' }}>
                        <Typography variant="body2" sx={{ fontWeight: 800, fontFamily: '"JetBrains Mono", monospace', fontSize: '0.8rem' }}>{row.domain}</Typography>
                      </TableCell>
                      <TableCell sx={{ color: 'rgba(255,255,255,0.6)', fontWeight: 600, fontSize: '0.8rem', borderBottom: '1px solid rgba(255,255,255,0.03)' }}>
                        {row.type}
                      </TableCell>
                      <TableCell sx={{ borderBottom: '1px solid rgba(255,255,255,0.03)' }}>
                        <Chip 
                          size="small" 
                          label={row.severity} 
                          sx={{ 
                            height: 18, fontSize: '0.6rem', fontWeight: 900,
                            bgcolor: alpha(getSeverityColor(row.severity), 0.1),
                            color: getSeverityColor(row.severity),
                            border: `1px solid ${alpha(getSeverityColor(row.severity), 0.3)}`
                          }} 
                        />
                      </TableCell>
                      <TableCell sx={{ color: '#00e5ff', fontWeight: 800, fontFamily: '"JetBrains Mono", monospace', fontSize: '0.8rem', borderBottom: '1px solid rgba(255,255,255,0.03)' }}>
                        {row.src_ip}
                      </TableCell>
                    </TableRow>
                  )) : (
                    <TableRow><TableCell colSpan={5} align="center" sx={{ py: 6, color: 'rgba(255,255,255,0.2)', fontWeight: 700 }}>NO ACTIVE THREATS RECORDED</TableCell></TableRow>
                  )}
                </TableBody>
              </Table>
            </TableContainer>
          </Paper>
        </Grid>

        {/* Global Blocklist Section */}
        <Grid item xs={12} lg={4}>
          <Paper sx={{ p: 0, borderRadius: '24px', overflow: 'hidden', height: '100%' }}>
            <Box sx={{ p: 3, display: 'flex', justifyContent: 'space-between', alignItems: 'center', borderBottom: '1px solid rgba(255,255,255,0.05)' }}>
               <Box display="flex" alignItems="center" gap={1.5}>
                  <BlockIcon sx={{ color: '#ff1744' }} />
                  <Typography variant="subtitle1" sx={{ fontWeight: 800 }}>ACTIVE BLOCKLIST</Typography>
               </Box>
               <IconButton size="small">
                  <MoreIcon fontSize="small" sx={{ color: 'rgba(255,255,255,0.3)' }} />
               </IconButton>
            </Box>
            
            <Box sx={{ p: 2, display: 'flex', flexDirection: 'column', gap: 1.5, maxHeight: 450, overflowY: 'auto' }}>
              {blockedDomains.length > 0 ? blockedDomains.map((domain, i) => (
                <Box key={i} sx={{ 
                  p: 2, 
                  bgcolor: 'rgba(255,255,255,0.02)', 
                  border: '1px solid rgba(255,255,255,0.05)',
                  borderRadius: '16px',
                  display: 'flex',
                  alignItems: 'center',
                  gap: 2,
                  transition: 'all 0.3s ease',
                  '&:hover': { bgcolor: alpha('#ff1744', 0.05), borderColor: alpha('#ff1744', 0.2) }
                }}>
                  <Avatar sx={{ bgcolor: alpha('#ff1744', 0.1), color: '#ff1744', width: 32, height: 32 }}>
                    <LanguageIcon sx={{ fontSize: 18 }} />
                  </Avatar>
                  <Box sx={{ flex: 1, minWidth: 0 }}>
                    <Typography variant="body2" noWrap sx={{ color: '#fff', fontWeight: 800, fontSize: '0.8rem', fontFamily: '"JetBrains Mono", monospace' }}>
                        {domain.domain}
                    </Typography>
                    <Box display="flex" alignItems="center" gap={1} mt={0.5}>
                       <Box sx={{ width: 6, height: 6, borderRadius: '50%', bgcolor: '#ff1744' }} />
                       <Typography variant="caption" sx={{ color: 'rgba(255,255,255,0.3)', fontWeight: 800, fontSize: '0.6rem' }}>
                          {domain.type.replace('_', ' ').toUpperCase()}
                       </Typography>
                    </Box>
                  </Box>
                  <IconButton size="small" sx={{ color: 'rgba(255,255,255,0.1)' }}>
                     <RefreshIcon sx={{ fontSize: 14 }} />
                  </IconButton>
                </Box>
              )) : (
                <Box sx={{ py: 10, textAlign: 'center' }}>
                    <Typography variant="caption" sx={{ color: 'rgba(255,255,255,0.2)', fontWeight: 800 }}>BLOCKLIST STATUS: EMPTY</Typography>
                </Box>
              )}
            </Box>
          </Paper>
        </Grid>
      </Grid>
    </Box>
  );
};

export default DNSDashboard;

