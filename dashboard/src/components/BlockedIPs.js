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
  IconButton,
  Tooltip,
  alpha,
  useTheme,
  Button,
  Avatar,
  Badge
} from '@mui/material';
import {
  Block as BlockIcon,
  Delete as DeleteIcon,
  Refresh as RefreshIcon,
  Warning as WarningIcon,
  Shield as ShieldIcon,
  Security as SecurityIcon,
  Lock as LockIcon,
  DomainDisabled as DomainDisabledIcon,
  Unlock as UnlockIcon,
  GppBad as GppBadIcon
} from '@mui/icons-material';
import api from '../services/api';

const BlockedIPs = () => {
  const theme = useTheme();
  const [blockedIPs, setBlockedIPs] = useState([]);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    loadBlockedIPs();
    const interval = setInterval(loadBlockedIPs, 30000);
    return () => clearInterval(interval);
  }, []);

  const loadBlockedIPs = async () => {
    try {
      const response = await api.get('/blocked-ips');
      setBlockedIPs(response.data);
    } catch (error) {
      console.error('Failed to load blocked IPs:', error);
    } finally {
      setLoading(false);
    }
  };

  const unblockIP = async (ip) => {
    try {
      await api.post(`/unblock-ip/${ip}`);
      loadBlockedIPs();
    } catch (error) {
      console.error('Failed to unblock IP:', error);
    }
  };

  const releaseAllFilters = async () => {
    if (window.confirm('Are you sure you want to release all IP blocks?')) {
      try {
        setLoading(true);
        for (const item of blockedIPs) {
          await api.post(`/unblock-ip/${item.ip}`);
        }
        await loadBlockedIPs();
      } catch (error) {
        console.error('Failed to release all filters:', error);
      } finally {
        setLoading(false);
      }
    }
  };

  const getTimeAgo = (timestamp) => {
    if (!timestamp) return '';
    const date = new Date(timestamp);
    const now = new Date();
    const diffMs = now - date;
    const diffMins = Math.floor(diffMs / 60000);
    const diffHours = Math.floor(diffMins / 60);

    if (diffMins < 1) return 'Just now';
    if (diffMins < 60) return `${diffMins}m ago`;
    if (diffHours < 24) return `${diffHours}h ago`;
    return date.toLocaleDateString();
  };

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
            <Box sx={{ width: 4, height: 16, borderRadius: 1, bgcolor: '#ff1744' }} />
            <Typography variant="h6" sx={{ fontWeight: 800, letterSpacing: '0.5px' }}>
              FIREWALL ENFORCEMENT
            </Typography>
            <Badge 
              badgeContent={blockedIPs.length} 
              sx={{
                '& .MuiBadge-badge': {
                  background: 'rgba(255, 23, 68, 0.1)',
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
            Active IP blocks and perimeter security rules
          </Typography>
        </Box>
        <IconButton size="small" onClick={() => loadBlockedIPs()} sx={{ bgcolor: 'rgba(255,255,255,0.03)' }}>
          <RefreshIcon fontSize="small" sx={{ color: 'rgba(255,255,255,0.6)' }} />
        </IconButton>
      </Box>

      {blockedIPs.length === 0 ? (
        <Box sx={{ py: 10, textAlign: 'center', opacity: 0.3 }}>
          <SecurityIcon sx={{ fontSize: 64, mb: 2 }} />
          <Typography variant="body2">No active blocks</Typography>
        </Box>
      ) : (
        <List sx={{ 
          flex: 1, 
          overflow: 'auto', 
          pr: 1,
          '&::-webkit-scrollbar': { width: '4px' },
          '&::-webkit-scrollbar-thumb': {
            background: 'rgba(255,255,255,0.05)',
            borderRadius: '10px'
          }
        }}>
          {blockedIPs.map((item, index) => (
            <ListItem 
              key={index} 
              disablePadding
              sx={{
                mb: 1.5,
                borderRadius: '12px',
                bgcolor: 'rgba(255,17,68,0.02)',
                border: '1px solid rgba(255,17,68,0.05)',
                transition: 'all 0.2s ease',
                '&:hover': {
                  bgcolor: 'rgba(255,17,68,0.04)',
                  borderColor: 'rgba(255,17,68,0.2)',
                  transform: 'translateX(4px)'
                }
              }}
            >
              <Box sx={{ p: 1.5, display: 'flex', alignItems: 'center', width: '100%', gap: 2 }}>
                <Avatar sx={{ bgcolor: 'rgba(255,17,68,0.1)', color: '#ff1744', border: '1px solid rgba(255,17,68,0.2)' }}>
                  <GppBadIcon fontSize="small" />
                </Avatar>
                
                <Box sx={{ flexGrow: 1 }}>
                  <Box display="flex" justifyContent="space-between" alignItems="center" mb={0.5}>
                    <Typography variant="body2" sx={{ fontFamily: '"JetBrains Mono", monospace', fontWeight: 700 }}>
                      {item.ip}
                    </Typography>
                    <Typography variant="caption" sx={{ color: 'rgba(255,255,255,0.4)', fontWeight: 600 }}>
                      {getTimeAgo(item.timestamp)}
                    </Typography>
                  </Box>
                  
                  <Box display="flex" alignItems="center" gap={1}>
                    <Typography variant="caption" sx={{ color: '#ff1744', fontWeight: 600, fontSize: '0.7rem' }}>
                      {item.reason || 'Persistent Threat'}
                    </Typography>
                    {item.country && (
                      <>
                        <Box sx={{ width: 3, height: 3, borderRadius: '50%', bgcolor: 'rgba(255,255,255,0.2)' }} />
                        <Typography variant="caption" sx={{ color: 'rgba(255,255,255,0.4)', fontSize: '0.7rem' }}>
                          Origin: {item.country}
                        </Typography>
                      </>
                    )}
                  </Box>
                </Box>

                <Tooltip title="Unblock & Restore Access">
                  <IconButton 
                    size="small" 
                    onClick={() => unblockIP(item.ip)}
                    sx={{ 
                      color: 'rgba(255,255,255,0.2)',
                      '&:hover': { color: '#00e676', bgcolor: 'rgba(0,230,118,0.1)' }
                    }}
                  >
                    <GppBadIcon fontSize="small" sx={{ transform: 'rotate(180deg)' }} />
                  </IconButton>
                </Tooltip>
              </Box>
            </ListItem>
          ))}
        </List>
      )}

      {blockedIPs.length > 0 && (
        <Button
          fullWidth
          onClick={releaseAllFilters}
          sx={{
            mt: 2,
            bgcolor: 'rgba(255,17,68,0.05)',
            color: '#ff1744',
            borderRadius: '10px',
            fontWeight: 700,
            fontSize: '0.75rem',
            '&:hover': { bgcolor: 'rgba(255,17,68,0.1)' }
          }}
        >
          RELEASE ALL FILTERS
        </Button>
      )}
    </Paper>
  );
};

export default BlockedIPs;