import React, { useState, useEffect } from 'react';
import {
  Paper,
  Typography,
  List,
  ListItem,
  ListItemText,
  ListItemIcon,
  Chip,
  Box,
  LinearProgress,
  Tooltip,
  IconButton,
  Button,
  alpha,
  useTheme,
  Collapse,
  Avatar
} from '@mui/material';
import {
  Public as PublicIcon,
  Warning as WarningIcon,
  Refresh as RefreshIcon,
  Flag as FlagIcon,
  Error as ErrorIcon,
  Security as SecurityIcon,
  LocationOn as LocationIcon,
  ExpandMore as ExpandMoreIcon,
  ExpandLess as ExpandLessIcon,
  ChevronRight as ChevronRightIcon
} from '@mui/icons-material';
import { getTopIPs } from '../services/api';

const TopIPs = () => {
  const theme = useTheme();
  const [ips, setIps] = useState([]);
  const [loading, setLoading] = useState(true);
  const [showAll, setShowAll] = useState(false);
  const [displayCount, setDisplayCount] = useState(6);

  useEffect(() => {
    loadTopIPs();
    const interval = setInterval(loadTopIPs, 30000);
    return () => clearInterval(interval);
  }, []);

  const loadTopIPs = async () => {
    try {
      const response = await getTopIPs(20);
      setIps(response.data);
    } catch (error) {
      console.error('Failed to load top IPs:', error);
    } finally {
      setLoading(false);
    }
  };

  const getFlagEmoji = (countryCode) => {
    if (!countryCode) return '🌐';
    const codePoints = countryCode.toUpperCase().split('').map(char => 127397 + char.charCodeAt());
    return String.fromCodePoint(...codePoints);
  };

  const getThreatColor = (level) => {
    switch (level) {
      case 'high': return '#ff1744';
      case 'medium': return '#ff9100';
      default: return '#00e5ff';
    }
  };

  const maxCount = Math.max(...ips.map(ip => ip.count), 1);
  const visibleIPs = showAll ? ips : ips.slice(0, displayCount);

  return (
    <Paper sx={{ 
      p: 3, 
      height: '100%', 
      display: 'flex', 
      flexDirection: 'column',
      borderRadius: '20px',
    }}>
      <Box display="flex" justifyContent="space-between" alignItems="flex-start" mb={3}>
        <Box>
          <Box display="flex" alignItems="center" gap={1.5} mb={0.5}>
            <Box sx={{ width: 4, height: 16, borderRadius: 1, bgcolor: '#00e5ff' }} />
            <Typography variant="h6" sx={{ fontWeight: 800, letterSpacing: '0.5px' }}>
              MALICIOUS SOURCE AUDIT
            </Typography>
          </Box>
          <Typography variant="caption" sx={{ color: 'rgba(255,255,255,0.4)', ml: 2.5 }}>
            Geographic distribution of high-frequency attack vectors
          </Typography>
        </Box>
        <IconButton size="small" onClick={() => loadTopIPs()} sx={{ bgcolor: 'rgba(255,255,255,0.03)' }}>
          <RefreshIcon fontSize="small" sx={{ color: 'rgba(255,255,255,0.6)' }} />
        </IconButton>
      </Box>

      {loading ? (
        <LinearProgress sx={{ borderRadius: 1, height: 2, bgcolor: 'rgba(255,255,255,0.05)', '& .MuiLinearProgress-bar': { bgcolor: '#00e5ff' } }} />
      ) : (
        <List sx={{ flex: 1, overflow: 'auto', pr: 1, '&::-webkit-scrollbar': { width: '4px' }, '&::-webkit-scrollbar-thumb': { background: 'rgba(255,255,255,0.05)', borderRadius: '10px' } }}>
          {visibleIPs.map((ip, index) => {
            const threatColor = getThreatColor(ip.threat_level);
            
            return (
              <ListItem 
                key={index} 
                disablePadding
                sx={{
                  mb: 1,
                  borderRadius: '12px',
                  bgcolor: 'rgba(255,255,255,0.01)',
                  border: '1px solid rgba(255,255,255,0.03)',
                  transition: 'all 0.2s ease',
                  '&:hover': {
                    bgcolor: 'rgba(255,255,255,0.03)',
                    borderColor: alpha(threatColor, 0.3),
                    transform: 'scale(1.01)'
                  }
                }}
              >
                <Box sx={{ p: 1.5, display: 'flex', alignItems: 'center', width: '100%', gap: 2 }}>
                  <Avatar sx={{ bgcolor: 'rgba(255,255,255,0.05)', width: 40, height: 40, border: '1px solid rgba(255,255,255,0.1)' }}>
                    <Typography variant="h6">{ip.country === 'Private Network' ? '💠' : '🌐'}</Typography>
                  </Avatar>
                  
                  <Box sx={{ flexGrow: 1 }}>
                    <Box display="flex" justifyContent="space-between" alignItems="center" mb={0.5}>
                      <Typography variant="body2" sx={{ fontFamily: '"JetBrains Mono", monospace', fontWeight: 700, fontSize: '0.85rem' }}>
                        {ip.ip}
                      </Typography>
                      <Typography variant="caption" sx={{ color: threatColor, fontWeight: 800 }}>
                        {ip.count} REQS
                      </Typography>
                    </Box>
                    
                    <Box display="flex" alignItems="center" gap={1} mb={1}>
                       <Typography variant="caption" sx={{ color: 'rgba(255,255,255,0.4)', fontSize: '0.7rem' }}>
                        {ip.country}
                      </Typography>
                    </Box>

                    <LinearProgress 
                      variant="determinate" 
                      value={(ip.count / maxCount) * 100} 
                      sx={{ 
                        height: 3, 
                        borderRadius: 1, 
                        bgcolor: 'rgba(255,255,255,0.05)',
                        '& .MuiLinearProgress-bar': { bgcolor: threatColor }
                      }} 
                    />
                  </Box>
                </Box>
              </ListItem>
            );
          })}
        </List>
      )}

      {ips.length > displayCount && (
        <Button 
          onClick={() => setShowAll(!showAll)}
          sx={{ 
            mt: 2, 
            bgcolor: 'rgba(255,255,255,0.03)', 
            color: 'rgba(255,255,255,0.6)',
            borderRadius: '10px',
            textTransform: 'none',
            fontSize: '0.75rem',
            '&:hover': { bgcolor: 'rgba(255,255,255,0.06)' }
          }}
        >
          {showAll ? 'Collapse List' : `View All ${ips.length} Targets`}
        </Button>
      )}
    </Paper>
  );
};

export default TopIPs;