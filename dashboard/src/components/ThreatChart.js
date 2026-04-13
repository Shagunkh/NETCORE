import React, { useState, useEffect } from 'react';
import {
  Paper,
  Typography,
  Box,
  FormControl,
  Select,
  MenuItem,
  CircularProgress,
  Alert,
  Chip,
  alpha,
  useTheme,
  IconButton,
  ToggleButton,
  ToggleButtonGroup
} from '@mui/material';
import {
  LineChart,
  Line,
  AreaChart,
  Area,
  BarChart,
  Bar,
  ScatterChart,
  Scatter,
  ZAxis,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  Legend,
  ResponsiveContainer,
  PieChart,
  Pie,
  Cell
} from 'recharts';
import {
  Timeline as TimelineIcon,
  BarChart as BarChartIcon,
  PieChart as PieChartIcon,
  ShowChart as ShowChartIcon,
  FilterList as FilterIcon,
  MoreVert as MoreIcon,
  GridOn as GridIcon,
  Speed as SpeedIcon
} from '@mui/icons-material';
import { getAlertHistory, getProtocolDistribution, getThreatTrends } from '../services/api';

const COLORS = ['#ff1744', '#ff9100', '#00e676', '#00e5ff', '#9c27b0'];

const ThreatChart = () => {
  const theme = useTheme();
  const [chartType, setChartType] = useState('area');
  const [timeRange, setTimeRange] = useState(24);
  const [history, setHistory] = useState([]);
  const [protocols, setProtocols] = useState([]);
  const [trends, setTrends] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);

  useEffect(() => {
    loadData();
  }, [timeRange]);

  const loadData = async () => {
    setLoading(true);
    try {
      const [historyRes, protocolsRes, trendsRes] = await Promise.all([
        getAlertHistory(timeRange),
        getProtocolDistribution(),
        getThreatTrends(7)
      ]);
      
      setHistory((historyRes.data || []).map(item => ({
        ...item,
        displayTime: item.time ? item.time.split(' ')[1] || item.time : item.time
      })));
      
      if (protocolsRes.data) {
        setProtocols(Object.entries(protocolsRes.data)
          .filter(([_, value]) => value > 0)
          .map(([name, value]) => ({ name, value })));
      }
      
      setTrends(trendsRes.data || []);
    } catch (error) {
      console.error('Failed to load chart data:', error);
      setError(error.message);
    } finally {
      setLoading(false);
    }
  };

  const CustomTooltip = ({ active, payload, label }) => {
    if (active && payload && payload.length) {
      return (
        <Paper sx={{ 
          p: 2, 
          bgcolor: 'rgba(16, 24, 39, 0.95)',
          backdropFilter: 'blur(10px)',
          border: '1px solid rgba(255,255,255,0.1)',
          boxShadow: '0 10px 40px rgba(0,0,0,0.5)',
          borderRadius: '12px'
        }}>
          <Typography variant="subtitle2" sx={{ color: '#fff', mb: 1, fontWeight: 700 }}>
            {label}
          </Typography>
          {payload.map((entry, index) => (
            <Box key={index} display="flex" alignItems="center" gap={1.5} mb={0.5}>
              <Box sx={{ width: 10, height: 10, borderRadius: '2px', bgcolor: entry.color }} />
              <Typography variant="caption" sx={{ color: 'rgba(255,255,255,0.7)', flexGrow: 1 }}>
                {entry.name}
              </Typography>
              <Typography variant="caption" sx={{ color: '#fff', fontWeight: 700 }}>
                {entry.value}
              </Typography>
            </Box>
          ))}
        </Paper>
      );
    }
    return null;
  };

  const renderChart = () => {
    if (history.length === 0 && chartType !== 'pie' && chartType !== 'area') {
      return (
        <Box sx={{ display: 'flex', justifyContent: 'center', alignItems: 'center', height: '100%' }}>
          <Typography color="text.secondary">No telemetry data available</Typography>
        </Box>
      );
    }

    switch (chartType) {
      case 'area':
        return (
          <AreaChart data={trends} margin={{ top: 10, right: 10, left: 0, bottom: 0 }}>
            <defs>
              <linearGradient id="colorHigh" x1="0" y1="0" x2="0" y2="1">
                <stop offset="5%" stopColor="#ff1744" stopOpacity={0.3}/>
                <stop offset="95%" stopColor="#ff1744" stopOpacity={0}/>
              </linearGradient>
              <linearGradient id="colorMed" x1="0" y1="0" x2="0" y2="1">
                <stop offset="5%" stopColor="#ff9100" stopOpacity={0.3}/>
                <stop offset="95%" stopColor="#ff9100" stopOpacity={0}/>
              </linearGradient>
              <linearGradient id="colorLow" x1="0" y1="0" x2="0" y2="1">
                <stop offset="5%" stopColor="#00e676" stopOpacity={0.3}/>
                <stop offset="95%" stopColor="#00e676" stopOpacity={0}/>
              </linearGradient>
            </defs>
            <CartesianGrid strokeDasharray="3 3" stroke="rgba(255,255,255,0.05)" vertical={false} />
            <XAxis dataKey="date" stroke="rgba(255,255,255,0.3)" tick={{ fontSize: 10 }} axisLine={false} tickLine={false} />
            <YAxis stroke="rgba(255,255,255,0.3)" tick={{ fontSize: 10 }} axisLine={false} tickLine={false} />
            <Tooltip content={<CustomTooltip />} />
            <Area type="monotone" dataKey="high" stroke="#ff1744" fillOpacity={1} fill="url(#colorHigh)" strokeWidth={3} />
            <Area type="monotone" dataKey="medium" stroke="#ff9100" fillOpacity={1} fill="url(#colorMed)" strokeWidth={3} />
            <Area type="monotone" dataKey="low" stroke="#00e676" fillOpacity={1} fill="url(#colorLow)" strokeWidth={3} />
          </AreaChart>
        );
      case 'heatmap':
        // Transforming history into a format suitable for heatmap (hour of day vs day of week or just simple buckets)
        const heatData = history.map((item, i) => ({
          x: i % 24, // Hour simulation
          y: Math.floor(i / 24) || 1, // Day simulation
          z: item.count || 0
        }));
        
        return (
          <ScatterChart margin={{ top: 20, right: 20, bottom: 20, left: 20 }}>
            <CartesianGrid strokeDasharray="3 3" stroke="rgba(255,255,255,0.05)" />
            <XAxis type="number" dataKey="x" name="Hour" stroke="rgba(255,255,255,0.3)" tick={{fontSize: 10}} domain={['dataMin', 'dataMax']} />
            <YAxis type="number" dataKey="y" name="Day" stroke="rgba(255,255,255,0.3)" tick={{fontSize: 10}} domain={['dataMin', 'dataMax']} />
            <ZAxis type="number" dataKey="z" range={[50, 400]} name="Events" />
            <Tooltip cursor={{strokeDasharray: '3 3'}} content={<CustomTooltip />} />
            <Scatter name="Threat Frequency" data={heatData} fill="#ff1744" shape="square">
              {heatData.map((entry, index) => (
                <Cell key={`cell-${index}`} fill={entry.z > 50 ? '#ff1744' : entry.z > 20 ? '#ff9100' : '#00e5ff'} />
              ))}
            </Scatter>
          </ScatterChart>
        );
      case 'gauge':
        // Calculate overall threat level for the gauge
        const totalAlerts = history.reduce((sum, item) => sum + (item.count || 0), 0);
        const gaugeData = [
          { name: 'Threat Level', value: totalAlerts, fill: totalAlerts > 100 ? '#ff1744' : totalAlerts > 50 ? '#ff9100' : '#00e676' },
          { name: 'Safe', value: Math.max(200 - totalAlerts, 0), fill: 'rgba(255,255,255,0.05)' }
        ];
        return (
          <Box sx={{ position: 'relative', width: '100%', height: '100%', display: 'flex', justifyContent: 'center', alignItems: 'center' }}>
            <PieChart width={400} height={300}>
              <Pie
                data={gaugeData}
                cx="50%"
                cy="70%"
                startAngle={180}
                endAngle={0}
                innerRadius={100}
                outerRadius={140}
                paddingAngle={0}
                dataKey="value"
                stroke="none"
              >
                {gaugeData.map((entry, index) => (
                  <Cell key={`cell-${index}`} fill={entry.fill} />
                ))}
              </Pie>
            </PieChart>
            <Box sx={{ position: 'absolute', top: '65%', left: '50%', transform: 'translate(-50%, -50%)', textAlign: 'center' }}>
              <Typography variant="h3" sx={{ fontWeight: 900, color: gaugeData[0].fill }}>{totalAlerts}</Typography>
              <Typography variant="caption" sx={{ color: 'rgba(255,255,255,0.5)', letterSpacing: '2px' }}>EVENTS</Typography>
            </Box>
          </Box>
        );
      default: return null;
    }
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
            <Box sx={{ width: 4, height: 16, borderRadius: 1, bgcolor: '#00e5ff' }} />
            <Typography variant="h6" sx={{ fontWeight: 800, letterSpacing: '0.5px' }}>
              THREAT INTELLIGENCE TRENDS
            </Typography>
          </Box>
          <Typography variant="caption" sx={{ color: 'rgba(255,255,255,0.4)', ml: 2.5 }}>
            Real-time heuristic analysis of incoming traffic patterns
          </Typography>
        </Box>
        
        <Box display="flex" gap={1}>
          <ToggleButtonGroup
            size="small"
            value={chartType}
            exclusive
            onChange={(e, val) => val && setChartType(val)}
            sx={{ 
              bgcolor: 'rgba(255,255,255,0.03)',
              '& .MuiToggleButton-root': {
                border: 'none',
                px: 1.5,
                color: 'rgba(255,255,255,0.4)',
                '&.Mui-selected': {
                  bgcolor: 'rgba(0, 229, 255, 0.1)',
                  color: '#00e5ff',
                }
              }
            }}
          >
            <ToggleButton value="area"><ShowChartIcon fontSize="small" /></ToggleButton>
            <ToggleButton value="area"><ShowChartIcon fontSize="small" /></ToggleButton>
            <ToggleButton value="heatmap"><GridIcon fontSize="small" /></ToggleButton>
            <ToggleButton value="gauge"><SpeedIcon fontSize="small" /></ToggleButton>
          </ToggleButtonGroup>

          <FormControl size="small">
            <Select
              value={timeRange}
              onChange={(e) => setTimeRange(e.target.value)}
              sx={{ 
                height: 32,
                fontSize: '0.75rem',
                bgcolor: 'rgba(255,255,255,0.03)',
                '& .MuiOutlinedInput-notchedOutline': { border: 'none' }
              }}
            >
              <MenuItem value={6}>6H</MenuItem>
              <MenuItem value={24}>24H</MenuItem>
              <MenuItem value={168}>7D</MenuItem>
            </Select>
          </FormControl>
        </Box>
      </Box>

      {loading ? (
        <Box sx={{ display: 'flex', justifyContent: 'center', alignItems: 'center', flexGrow: 1 }}>
          <CircularProgress size={30} sx={{ color: '#00e5ff' }} />
        </Box>
      ) : (
        <Box sx={{ flexGrow: 1, height: 350, width: '100%' }}>
          <ResponsiveContainer width="100%" height="100%">
            {renderChart()}
          </ResponsiveContainer>
        </Box>
      )}

      {/* Summary Footer */}
      {!loading && trends.length > 0 && (
        <Box sx={{ 
          mt: 2, 
          pt: 2, 
          borderTop: '1px solid rgba(255,255,255,0.05)',
          display: 'flex',
          justifyContent: 'space-between'
        }}>
          <Box display="flex" gap={3}>
            <Box>
              <Typography variant="caption" display="block" sx={{ color: 'rgba(255,255,255,0.4)' }}>HIGH RISK</Typography>
              <Typography variant="subtitle2" color="#ff1744" fontWeight={800}>
                {trends.reduce((sum, d) => sum + (d.high || 0), 0)}
              </Typography>
            </Box>
            <Box>
              <Typography variant="caption" display="block" sx={{ color: 'rgba(255,255,255,0.4)' }}>MEDIUM RISK</Typography>
              <Typography variant="subtitle2" color="#ff9100" fontWeight={800}>
                {trends.reduce((sum, d) => sum + (d.medium || 0), 0)}
              </Typography>
            </Box>
          </Box>
          <Box sx={{ display: 'flex', alignItems: 'center', gap: 1 }}>
             <Chip 
              icon={<FilterIcon sx={{ fontSize: '14px !important' }} />}
              label="Filtered Data" 
              size="small" 
              sx={{ bgcolor: 'rgba(255,255,255,0.03)', fontSize: '10px' }} 
            />
          </Box>
        </Box>
      )}
    </Paper>
  );
};

export default ThreatChart;