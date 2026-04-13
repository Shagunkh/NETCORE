import React, { useState, useEffect } from 'react';
import {
  Paper,
  Typography,
  Box,
  Slider,
  FormControl,
  Select,
  MenuItem,
  Button,
  Chip,
  alpha,
  useTheme,
  Tooltip
} from '@mui/material';
import {
  Refresh as RefreshIcon,
  History as HistoryIcon,
  Timeline as TimelineIcon,
  Warning as WarningIcon,
  DateRange as DateRangeIcon
} from '@mui/icons-material';
import api from '../services/api';

const TimeRangeSlider = ({ onRangeChange }) => {
  const theme = useTheme();
  const [range, setRange] = useState([0, 24]);
  const [timeRange, setTimeRange] = useState('24h');
  const [alertStats, setAlertStats] = useState([]);
  const [maxAlerts, setMaxAlerts] = useState(0);
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    loadAlertStats();
    const interval = setInterval(loadAlertStats, 60000);
    return () => clearInterval(interval);
  }, [timeRange]);

  const loadAlertStats = async () => {
    setLoading(true);
    try {
      let hours = 24;
      if (timeRange === '7d') hours = 168;
      if (timeRange === '30d') hours = 720;
      
      const response = await api.get(`/alerts/history?hours=${hours}`);
      const stats = response.data || [];
      setAlertStats(stats);
      
      // Calculate max alerts for bar chart scaling
      const max = Math.max(...stats.map(s => Number(s.count) || 0), 1);
      setMaxAlerts(max);
      
      // Adjust range based on data length
      if (stats.length > 0) {
        setRange([0, stats.length - 1]);
      }
    } catch (error) {
      console.error('Failed to load alert stats:', error);
      setAlertStats([]);
    } finally {
      setLoading(false);
    }
  };

  const handleRangeChange = (event, newValue) => {
    setRange(newValue);
    if (onRangeChange && alertStats.length > 0) {
      // Calculate actual time range based on selected indices
      const startIndex = newValue[0];
      const endIndex = newValue[1];
      
      if (alertStats[startIndex] && alertStats[endIndex]) {
        onRangeChange({ 
          start: alertStats[startIndex].time,
          end: alertStats[endIndex].time,
          startIndex,
          endIndex
        });
      }
    }
  };

  const handleTimeRangeChange = (event) => {
    const newRange = event.target.value;
    setTimeRange(newRange);
    
    // Reset range based on new time period
    if (newRange === '24h') {
      setRange([0, 24]);
    } else if (newRange === '7d') {
      setRange([0, 7]);
    } else {
      setRange([0, 30]);
    }
  };

  const handleBarClick = (index) => {
    setRange([index, index]);
  };

  const formatTimeRange = () => {
    if (range[0] === range[1]) {
      return `Point ${range[0] + 1}`;
    }
    return `Points ${range[0] + 1} - ${range[1] + 1}`;
  };

  const getAlertCountInRange = () => {
    if (!alertStats.length) return 0;
    return alertStats
      .slice(range[0], range[1] + 1)
      .reduce((sum, s) => sum + (Number(s.count) || 0), 0);
  };

  const formatAxisLabel = (timeStr) => {
    if (!timeStr) return '';
    // Extract time portion (HH:MM)
    const match = timeStr.match(/(\d{2}:\d{2})/);
    return match ? match[1] : timeStr.slice(5, 10);
  };

  return (
    <Paper sx={{ 
      p: 2, 
      mb: 2,
      background: 'linear-gradient(135deg, #0a0f0f 0%, #1a1f1f 100%)',
      border: '1px solid #2a2f2f',
      boxShadow: '0 8px 32px rgba(0,0,0,0.4)',
      position: 'relative',
      overflow: 'hidden',
      '&::before': {
        content: '""',
        position: 'absolute',
        top: 0,
        left: 0,
        right: 0,
        height: '2px',
        background: 'linear-gradient(90deg, #00e5ff, #ff1744, #ff9100, #00e5ff)',
        backgroundSize: '300% 100%',
        animation: 'gradient 3s ease infinite',
      },
      '@keyframes gradient': {
        '0%': { backgroundPosition: '0% 50%' },
        '50%': { backgroundPosition: '100% 50%' },
        '100%': { backgroundPosition: '0% 50%' },
      }
    }}>
      <Box display="flex" justifyContent="space-between" alignItems="center" mb={2}>
        <Box display="flex" alignItems="center" gap={1}>
          <TimelineIcon sx={{ color: '#00e5ff' }} />
          <Typography variant="h6" sx={{ 
            fontWeight: 600,
            background: 'linear-gradient(135deg, #fff 0%, #00e5ff 100%)',
            WebkitBackgroundClip: 'text',
            WebkitTextFillColor: 'transparent',
          }}>
            ALERT TIMELINE
          </Typography>
          <Chip
            size="small"
            label={`${alertStats.length} data points`}
            sx={{
              background: '#1a1f1f',
              border: '1px solid #00e5ff',
              color: '#00e5ff',
              fontSize: '0.7rem',
              height: 20,
            }}
          />
        </Box>
        <Box display="flex" gap={1}>
          <FormControl size="small" sx={{ minWidth: 120 }}>
            <Select 
              value={timeRange} 
              onChange={handleTimeRangeChange}
              sx={{
                color: '#00e5ff',
                borderColor: '#2a2f2f',
                '& .MuiOutlinedInput-notchedOutline': {
                  borderColor: '#2a2f2f',
                },
                '&:hover .MuiOutlinedInput-notchedOutline': {
                  borderColor: '#00e5ff',
                },
              }}
            >
              <MenuItem value="24h">
                <Box display="flex" alignItems="center" gap={1}>
                  <HistoryIcon sx={{ fontSize: 16, color: '#ff1744' }} />
                  Last 24 Hours
                </Box>
              </MenuItem>
              <MenuItem value="7d">
                <Box display="flex" alignItems="center" gap={1}>
                  <DateRangeIcon sx={{ fontSize: 16, color: '#ff9100' }} />
                  Last 7 Days
                </Box>
              </MenuItem>
              <MenuItem value="30d">
                <Box display="flex" alignItems="center" gap={1}>
                  <DateRangeIcon sx={{ fontSize: 16, color: '#00e5ff' }} />
                  Last 30 Days
                </Box>
              </MenuItem>
            </Select>
          </FormControl>
          <Tooltip title="Refresh Data">
            <Button 
              size="small" 
              variant="outlined" 
              startIcon={<RefreshIcon />}
              onClick={loadAlertStats}
              disabled={loading}
              sx={{
                color: '#00e5ff',
                borderColor: '#2a2f2f',
                '&:hover': {
                  borderColor: '#00e5ff',
                  background: 'rgba(0,229,255,0.1)',
                },
                '&.Mui-disabled': {
                  borderColor: '#2a2f2f',
                  color: '#666',
                }
              }}
            >
              {loading ? 'Loading...' : 'Refresh'}
            </Button>
          </Tooltip>
        </Box>
      </Box>

      {/* Mini bar chart - Histogram */}
      <Box sx={{ 
        height: 100, 
        display: 'flex', 
        alignItems: 'flex-end', 
        mb: 2,
        p: 1,
        background: 'rgba(0,0,0,0.3)',
        borderRadius: 1,
        border: '1px solid #2a2f2f',
      }}>
        {alertStats.length === 0 ? (
          <Box sx={{ width: '100%', textAlign: 'center', color: '#666' }}>
            No alert data available
          </Box>
        ) : (
          alertStats.map((stat, index) => {
            const count = Number(stat.count) || 0;
            const height = maxAlerts > 0 ? (count / maxAlerts) * 80 : 0;
            const isInRange = index >= range[0] && index <= range[1];
            
            // Determine color based on count
            let barColor = '#666';
            if (count >= 10) barColor = '#ff1744';
            else if (count >= 5) barColor = '#ff9100';
            else if (count >= 1) barColor = '#00e5ff';
            
            return (
              <Tooltip
                key={index}
                title={`${stat.time || 'Unknown'}: ${count} alerts`}
                arrow
              >
                <Box
                  sx={{
                    flex: 1,
                    mx: 0.3,
                    height: 80,
                    display: 'flex',
                    flexDirection: 'column',
                    justifyContent: 'flex-end',
                    cursor: 'pointer',
                    transition: 'all 0.2s ease',
                    '&:hover': {
                      transform: 'scale(1.05)',
                    }
                  }}
                  onClick={() => handleBarClick(index)}
                >
                  <Box
                    sx={{
                      height: `${height}px`,
                      minHeight: count > 0 ? 4 : 2,
                      bgcolor: isInRange ? barColor : alpha(barColor, 0.3),
                      border: isInRange ? `1px solid ${barColor}` : '1px solid transparent',
                      borderRadius: '4px 4px 0 0',
                      transition: 'all 0.2s',
                      boxShadow: isInRange ? `0 0 10px ${barColor}` : 'none',
                    }}
                  />
                  {index % 4 === 0 && (
                    <Typography 
                      variant="caption" 
                      sx={{ 
                        mt: 0.5, 
                        fontSize: '0.6rem', 
                        color: '#666',
                        textAlign: 'center',
                      }}
                    >
                      {formatAxisLabel(stat.time)}
                    </Typography>
                  )}
                </Box>
              </Tooltip>
            );
          })
        )}
      </Box>

      {/* Range slider */}
      <Box sx={{ px: 1, mt: 2 }}>
        <Slider
          value={range}
          onChange={handleRangeChange}
          valueLabelDisplay="auto"
          valueLabelFormat={formatTimeRange}
          min={0}
          max={alertStats.length > 0 ? alertStats.length - 1 : 24}
          disabled={alertStats.length === 0}
          sx={{
            color: '#00e5ff',
            '& .MuiSlider-thumb': {
              background: '#00e5ff',
              boxShadow: '0 0 10px #00e5ff',
              '&:hover': {
                boxShadow: '0 0 20px #00e5ff',
              },
            },
            '& .MuiSlider-track': {
              background: 'linear-gradient(90deg, #00e5ff, #ff1744)',
            },
            '& .MuiSlider-rail': {
              background: '#2a2f2f',
            },
            '& .MuiSlider-mark': {
              background: '#666',
            },
            '& .MuiSlider-markLabel': {
              color: '#888',
              fontSize: '0.75rem',
            },
          }}
          marks={alertStats.length > 0 ? [
            { value: 0, label: 'Now' },
            { value: alertStats.length - 1, label: timeRange === '24h' ? '24h' : timeRange === '7d' ? '7d' : '30d' }
          ] : [
            { value: 0, label: 'Now' },
            { value: 24, label: '24h' }
          ]}
        />
      </Box>

      {/* Stats and Info */}
      <Box display="flex" justifyContent="space-between" alignItems="center" mt={2}>
        <Box display="flex" gap={1} flexWrap="wrap">
          <Chip 
            label={`Selected: ${formatTimeRange()}`} 
            size="small" 
            sx={{
              background: 'rgba(0,229,255,0.1)',
              border: '1px solid #00e5ff',
              color: '#00e5ff',
            }}
          />
          <Chip 
            label={`Alerts: ${getAlertCountInRange()}`} 
            size="small"
            sx={{
              background: 'rgba(255,23,68,0.1)',
              border: '1px solid #ff1744',
              color: '#ff1744',
            }}
          />
          {range[0] !== range[1] && (
            <Chip 
              label={`Range: ${range[1] - range[0] + 1} points`} 
              size="small"
              sx={{
                background: 'rgba(255,145,0,0.1)',
                border: '1px solid #ff9100',
                color: '#ff9100',
              }}
            />
          )}
        </Box>
        
        <Box display="flex" alignItems="center" gap={2}>
          <Box display="flex" alignItems="center" gap={0.5}>
            <Box sx={{ width: 8, height: 8, borderRadius: '50%', bgcolor: '#ff1744' }} />
            <Typography variant="caption" sx={{ color: '#888' }}>High (10+)</Typography>
          </Box>
          <Box display="flex" alignItems="center" gap={0.5}>
            <Box sx={{ width: 8, height: 8, borderRadius: '50%', bgcolor: '#ff9100' }} />
            <Typography variant="caption" sx={{ color: '#888' }}>Med (5-9)</Typography>
          </Box>
          <Box display="flex" alignItems="center" gap={0.5}>
            <Box sx={{ width: 8, height: 8, borderRadius: '50%', bgcolor: '#00e5ff' }} />
            <Typography variant="caption" sx={{ color: '#888' }}>Low (1-4)</Typography>
          </Box>
        </Box>
      </Box>

      {/* Helper text */}
      <Typography variant="caption" sx={{ color: '#666', display: 'block', textAlign: 'right', mt: 1 }}>
        Click on bars to select single point • Drag slider to select range
      </Typography>
    </Paper>
  );
};

export default TimeRangeSlider;