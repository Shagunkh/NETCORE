import React, { useState, useEffect } from 'react';
import {
  Paper,
  List,
  ListItem,
  ListItemText,
  ListItemIcon,
  Typography,
  Chip,
  Box,
  IconButton,
  Badge,
  alpha,
  useTheme,
  Fade,
  Grow,
  Avatar
} from '@mui/material';
import {
  Warning as WarningIcon,
  Error as ErrorIcon,
  Info as InfoIcon,
  Refresh as RefreshIcon,
  Delete as DeleteIcon,
  Timeline as TimelineIcon,
  NetworkCheck as NetworkIcon,
  Speed as SpeedIcon,
  Shield as ShieldIcon,
  ChevronRight as ChevronRightIcon
} from '@mui/icons-material';
import { getRecentAlerts } from '../services/api';
import websocket from '../services/websocket';

const AlertFeed = () => {
  const theme = useTheme();
  const [alerts, setAlerts] = useState([]);
  const [loading, setLoading] = useState(false);
  const [newAlertId, setNewAlertId] = useState(null);

  useEffect(() => {
    loadRecentAlerts();
    websocket.connect();
    websocket.on('alert', (newAlert) => {
      setNewAlertId(Date.now());
      setAlerts(prev => [newAlert, ...prev].slice(0, 100));
      setTimeout(() => setNewAlertId(null), 2000);
    });

    return () => websocket.disconnect();
  }, []);

  const loadRecentAlerts = async () => {
    setLoading(true);
    try {
      const response = await getRecentAlerts(50);
      setAlerts(response.data);
    } catch (error) {
      console.error('Failed to load alerts:', error);
    }
    setLoading(false);
  };

  const getAlertColor = (level) => {
    switch (level) {
      case 'HIGH': return '#ff1744';
      case 'MEDIUM': return '#ff9100';
      default: return '#00e5ff';
    }
  };

  const formatTime = (timestamp) => {
    const date = new Date(timestamp);
    return date.toLocaleTimeString('en-US', { 
      hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false 
    });
  };

  return (
    <Paper 
      sx={{ 
        p: 3, 
        height: '100%', 
        display: 'flex', 
        flexDirection: 'column',
        borderRadius: '20px',
      }}
    >
      {/* Header */}
      <Box display="flex" justifyContent="space-between" alignItems="center" mb={3}>
        <Box>
          <Box display="flex" alignItems="center" gap={1.5} mb={0.5}>
            <Box sx={{ width: 4, height: 16, borderRadius: 1, bgcolor: '#ff1744' }} />
            <Typography variant="h6" sx={{ fontWeight: 800, letterSpacing: '0.5px' }}>
              REAL-TIME THREAT FEED
            </Typography>
            <Badge 
              badgeContent={alerts.length} 
              sx={{
                '& .MuiBadge-badge': {
                  background: 'rgba(255, 23, 68, 0.2)',
                  color: '#ff1744',
                  border: '1px solid #ff1744',
                  fontWeight: 800,
                  fontSize: '0.65rem'
                },
                ml: 2
              }}
            />
          </Box>
          <Typography variant="caption" sx={{ color: 'rgba(255,255,255,0.4)', ml: 2.5 }}>
            Live monitoring of anomalous network behavior
          </Typography>
        </Box>
        <Box display="flex" gap={1}>
          <IconButton size="small" onClick={loadRecentAlerts} sx={{ bgcolor: 'rgba(255,255,255,0.03)' }}>
            <RefreshIcon fontSize="small" sx={{ color: 'rgba(255,255,255,0.6)' }} />
          </IconButton>
        </Box>
      </Box>

      {/* Alert List */}
      <List 
        sx={{ 
          flex: 1, 
          overflow: 'auto', 
          maxHeight: '600px',
          pr: 1,
          '&::-webkit-scrollbar': { width: '4px' },
          '&::-webkit-scrollbar-thumb': {
            background: 'rgba(255,255,255,0.05)',
            borderRadius: '10px'
          }
        }}
      >
        {alerts.length === 0 ? (
          <Box sx={{ py: 10, textAlign: 'center', opacity: 0.3 }}>
            <ShieldIcon sx={{ fontSize: 64, mb: 2 }} />
            <Typography variant="body2">No threats detected</Typography>
          </Box>
        ) : (
          alerts.map((alert, index) => {
            const level = alert.threat_level || 'LOW';
            const color = getAlertColor(level);
            
            return (
              <Fade in={true} key={index}>
                <ListItem
                  disablePadding
                  sx={{
                    mb: 1.5,
                    borderRadius: '12px',
                    bgcolor: 'rgba(255,255,255,0.02)',
                    border: index === 0 ? `1px solid ${alpha(color, 0.3)}` : '1px solid rgba(255,255,255,0.05)',
                    transition: 'all 0.2s ease',
                    overflow: 'hidden',
                    '&:hover': {
                      bgcolor: 'rgba(255,255,255,0.04)',
                      transform: 'translateX(4px)',
                      borderColor: alpha(color, 0.5)
                    }
                  }}
                >
                  <Box sx={{ width: 4, height: '80px', bgcolor: color }} />
                  <Box sx={{ p: 1.5, flexGrow: 1 }}>
                    <Box display="flex" justifyContent="space-between" alignItems="center" mb={1}>
                      <Box display="flex" alignItems="center" gap={1}>
                        <Typography variant="caption" sx={{ 
                          fontFamily: '"JetBrains Mono", monospace', 
                          color: color, 
                          fontWeight: 800,
                          fontSize: '0.7rem'
                        }}>
                          [{level}]
                        </Typography>
                        <Typography variant="caption" sx={{ color: 'rgba(255,255,255,0.3)', fontSize: '0.7rem' }}>
                          {formatTime(alert.timestamp)}
                        </Typography>
                      </Box>
                      <Typography variant="caption" sx={{ color: 'rgba(255,255,255,0.4)', fontWeight: 700 }}>
                        SCORE: {alert.anomaly_score?.toFixed(3)}
                      </Typography>
                    </Box>

                    <Box display="flex" alignItems="center" gap={1} mb={1}>
                      <Typography variant="body2" sx={{ fontFamily: '"JetBrains Mono", monospace', fontSize: '0.8rem', fontWeight: 600 }}>
                        {alert.src_ip}
                      </Typography>
                      <ChevronRightIcon sx={{ fontSize: 14, color: 'rgba(255,255,255,0.2)' }} />
                      <Typography variant="body2" sx={{ fontFamily: '"JetBrains Mono", monospace', fontSize: '0.8rem', color: '#00e5ff', fontWeight: 600 }}>
                        {alert.dst_ip}
                      </Typography>
                    </Box>

                    <Box display="flex" gap={1}>
                      <Chip 
                        label={alert.protocol === 6 ? 'TCP' : alert.protocol === 17 ? 'UDP' : 'ICMP'} 
                        size="small" 
                        sx={{ height: 18, fontSize: '0.65rem', bgcolor: 'rgba(255,255,255,0.05)', color: 'rgba(255,255,255,0.6)' }} 
                      />
                      <Chip 
                        label={`Port ${alert.dst_port}`} 
                        size="small" 
                        sx={{ height: 18, fontSize: '0.65rem', bgcolor: 'rgba(255,255,255,0.05)', color: 'rgba(255,255,255,0.6)' }} 
                      />
                    </Box>
                  </Box>
                </ListItem>
              </Fade>
            );
          })
        )}
      </List>
    </Paper>
  );
};

export default AlertFeed;