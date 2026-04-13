import React, { useState, useEffect } from 'react';
import {
  Grid,
  Paper,
  Typography,
  Box,
  CircularProgress,
  alpha,
  useTheme,
  Tooltip,
  Chip
} from '@mui/material';
import {
  Warning as WarningIcon,
  Security as SecurityIcon,
  NetworkCheck as NetworkIcon,
  Timeline as TimelineIcon,
  Bolt as BoltIcon,
  Speed as SpeedIcon,
  OnlinePrediction as OnlineIcon,
  Terminal as TerminalIcon,
  Code as CodeIcon,
  Dns as DnsIcon,
  Https as HttpsIcon,
  TrendingUp as TrendingUpIcon,
  TrendingDown as TrendingDownIcon
} from '@mui/icons-material';
import { getFlowSummary, getSystemStatus, getComplianceStatistics } from '../services/api';

const StatsCard = ({ title, value, icon, color, subtitle, trend }) => {
  const theme = useTheme();
  
  return (
    <Paper 
      sx={{ 
        p: 2.5, 
        height: '100%',
        background: `linear-gradient(135deg, ${alpha(color, 0.05)} 0%, rgba(16, 24, 39, 0.4) 100%)`,
        backdropFilter: 'blur(10px)',
        border: `1px solid ${alpha(color, 0.2)}`,
        borderRadius: '16px',
        position: 'relative',
        overflow: 'hidden',
        transition: 'all 0.4s cubic-bezier(0.4, 0, 0.2, 1)',
        display: 'flex',
        flexDirection: 'column',
        justifyContent: 'space-between',
        '&:hover': {
          transform: 'translateY(-6px)',
          borderColor: alpha(color, 0.5),
          boxShadow: `0 12px 40px ${alpha(color, 0.15)}`,
          '& .stat-icon-bg': {
            transform: 'scale(1.2) rotate(10deg)',
            opacity: 0.15,
          }
        }
      }}
    >
      {/* Decorative background icon */}
      <Box 
        className="stat-icon-bg"
        sx={{ 
          position: 'absolute',
          right: -10,
          top: -10,
          fontSize: 100,
          color: color,
          opacity: 0.05,
          transition: 'all 0.6s ease',
          zIndex: 0,
          pointerEvents: 'none',
        }}
      >
        {icon}
      </Box>

      <Box sx={{ position: 'relative', zIndex: 1 }}>
        <Box display="flex" justifyContent="space-between" alignItems="flex-start">
          <Typography 
            variant="overline" 
            sx={{ 
              color: 'rgba(255,255,255,0.5)',
              fontWeight: 700,
              letterSpacing: '1.5px',
              fontFamily: '"Outfit", sans-serif',
            }}
          >
            {title}
          </Typography>
          <Box sx={{ 
            p: 1, 
            borderRadius: '10px', 
            bgcolor: alpha(color, 0.1), 
            color: color,
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'center',
            boxShadow: `0 0 15px ${alpha(color, 0.2)}`
          }}>
            {React.cloneElement(icon, { sx: { fontSize: 20 } })}
          </Box>
        </Box>

        <Typography 
          variant="h3" 
          sx={{ 
            mt: 2,
            fontWeight: 800,
            color: '#fff',
            fontFamily: '"Outfit", sans-serif',
            letterSpacing: '-1px',
          }}
        >
          {typeof value === 'number' ? value.toLocaleString() : value}
        </Typography>
      </Box>

      <Box sx={{ mt: 2, display: 'flex', alignItems: 'center', gap: 1, position: 'relative', zIndex: 1 }}>
        {trend !== undefined && (
          <Chip
            size="small"
            icon={trend >= 0 ? <TrendingUpIcon style={{ fontSize: 14 }} /> : <TrendingDownIcon style={{ fontSize: 14 }} />}
            label={`${Math.abs(trend)}%`}
            sx={{
              height: 20,
              fontSize: '0.7rem',
              bgcolor: trend >= 0 ? alpha('#4caf50', 0.1) : alpha('#ff1744', 0.1),
              color: trend >= 0 ? '#4caf50' : '#ff1744',
              border: `1px solid ${trend >= 0 ? alpha('#4caf50', 0.2) : alpha('#ff1744', 0.2)}`,
              '& .MuiChip-icon': { color: 'inherit' }
            }}
          />
        )}
        <Typography variant="caption" sx={{ color: 'rgba(255,255,255,0.4)', fontWeight: 500 }}>
          {subtitle}
        </Typography>
      </Box>

      {/* Subtle bottom progress-like line */}
      <Box 
        sx={{ 
          position: 'absolute',
          bottom: 0,
          left: 0,
          width: '100%',
          height: '3px',
          background: `linear-gradient(90deg, transparent, ${alpha(color, 0.5)}, transparent)`,
        }}
      />
    </Paper>
  );
};

const StatsCards = () => {
  const [flowSummary, setFlowSummary] = useState(null);
  const [systemStatus, setSystemStatus] = useState(null);
  const [complianceScore, setComplianceScore] = useState(null);
  const [loading, setLoading] = useState(true);
  const [previousValues, setPreviousValues] = useState({});

  useEffect(() => {
    loadStats();
    const interval = setInterval(loadStats, 10000);
    return () => clearInterval(interval);
  }, []);

  const loadStats = async () => {
    try {
      const [flowRes, statusRes, complianceRes] = await Promise.all([
        getFlowSummary(),
        getSystemStatus(),
        getComplianceStatistics().catch(() => null)
      ]);
      
      if (flowSummary) {
        setPreviousValues({
          flows: flowSummary.total_flows,
          anomalies: flowSummary.anomalous_flows,
        });
      }
      
      setFlowSummary(flowRes.data);
      setSystemStatus(statusRes.data);
      if (complianceRes?.data?.overall_score !== undefined) {
        setComplianceScore(complianceRes.data.overall_score);
      }
    } catch (error) {
      console.error('Failed to load stats:', error);
    } finally {
      setLoading(false);
    }
  };

  const calculateTrend = (current, previous) => {
    if (!previous || previous === 0) return 0;
    return Math.round(((current - previous) / previous) * 100);
  };

  if (loading) {
    return (
      <Box sx={{ display: 'flex', justifyContent: 'center', p: 4 }}>
        <CircularProgress size={24} sx={{ color: '#00e5ff' }} />
      </Box>
    );
  }

  const isConnected = systemStatus?.kafka_connected && systemStatus?.redis_connected;
  const flowTrend = calculateTrend(flowSummary?.total_flows || 0, previousValues.flows);
  const anomalyTrend = calculateTrend(flowSummary?.anomalous_flows || 0, previousValues.anomalies);

  const colors = {
    primary: '#00e5ff',
    secondary: '#ff1744',
    success: '#00e676',
    warning: '#ff9100',
  };

  // Compute real health score from actual security data:
  // 50% weight: compliance score (0 when violations detected, 100 when clean)
  // 30% weight: low anomaly ratio (fewer threats = healthier network)
  // 20% weight: system connectivity (Kafka + Redis)
  const totalFlows = flowSummary?.total_flows || 0;
  const anomalousFlows = flowSummary?.anomalous_flows || 0;
  const anomalyRatio = totalFlows > 0 ? anomalousFlows / totalFlows : 0;
  const anomalyScore = Math.max(0, 100 - Math.round(anomalyRatio * 100 * 10));
  const connectivityScore = isConnected ? 100 : (systemStatus?.redis_connected ? 50 : 0);
  const baseCompliance = complianceScore !== null ? complianceScore : 100;
  const healthScore = Math.min(100, Math.max(0, Math.round(
    (baseCompliance * 0.50) + (anomalyScore * 0.30) + (connectivityScore * 0.20)
  )));
  const healthLabel = healthScore >= 85 ? 'All systems nominal'
    : healthScore >= 60 ? 'Security posture degraded'
    : healthScore >= 30 ? 'Critical violations detected'
    : 'CRITICAL — Immediate action required';
  const healthColor = healthScore >= 85 ? colors.primary
    : healthScore >= 60 ? colors.warning
    : colors.secondary;

  return (
    <Box>
      <Grid container spacing={3}>
        <Grid item xs={12} sm={6} md={3}>
          <StatsCard
            title="TOTAL TRAFFIC"
            value={flowSummary?.total_flows || 0}
            icon={<NetworkIcon />}
            color={colors.primary}
            subtitle="Packets analyzed"
            trend={flowTrend}
          />
        </Grid>

        <Grid item xs={12} sm={6} md={3}>
          <StatsCard
            title="THREATS DETECTED"
            value={flowSummary?.anomalous_flows || 0}
            icon={<WarningIcon />}
            color={colors.secondary}
            subtitle="High severity alerts"
            trend={anomalyTrend}
          />
        </Grid>

        <Grid item xs={12} sm={6} md={3}>
          <StatsCard
            title="ACTIVE SESSIONS"
            value={systemStatus?.active_flows || 0}
            icon={<TimelineIcon />}
            color={colors.success}
            subtitle="Live connections"
          />
        </Grid>

        <Grid item xs={12} sm={6} md={3}>
          <StatsCard
            title="HEALTH SCORE"
            value={`${healthScore}%`}
            icon={<SecurityIcon />}
            color={healthColor}
            subtitle={healthLabel}
          />
        </Grid>
      </Grid>

      {/* System Status Sub-bar */}
      <Box sx={{ 
        mt: 3, 
        p: 1.5, 
        borderRadius: '12px', 
        bgcolor: 'rgba(255,255,255,0.02)', 
        border: '1px solid rgba(255,255,255,0.05)',
        display: 'flex',
        gap: 4,
        alignItems: 'center'
      }}>
        <Typography variant="caption" sx={{ color: 'rgba(255,255,255,0.4)', fontWeight: 700, fontFamily: '"JetBrains Mono", monospace' }}>
          CORE TELEMETRY:
        </Typography>
        
        <Box display="flex" alignItems="center" gap={1}>
          <Box sx={{ width: 6, height: 6, borderRadius: '50%', bgcolor: systemStatus?.kafka_connected ? '#4caf50' : '#ff1744' }} />
          <Typography variant="caption" sx={{ color: '#fff', fontWeight: 600 }}>KAFKA</Typography>
        </Box>

        <Box display="flex" alignItems="center" gap={1}>
          <Box sx={{ width: 6, height: 6, borderRadius: '50%', bgcolor: systemStatus?.redis_connected ? '#4caf50' : '#ff1744' }} />
          <Typography variant="caption" sx={{ color: '#fff', fontWeight: 600 }}>REDIS</Typography>
        </Box>

        <Box display="flex" alignItems="center" gap={1}>
          <Box sx={{ width: 6, height: 6, borderRadius: '50%', bgcolor: systemStatus?.model_loaded ? '#4caf50' : '#ff9100' }} />
          <Typography variant="caption" sx={{ color: '#fff', fontWeight: 600 }}>AI MODELS</Typography>
        </Box>

        <Box sx={{ flexGrow: 1 }} />

        <Typography variant="caption" sx={{ color: 'rgba(255,255,255,0.3)', fontFamily: '"JetBrains Mono", monospace' }}>
          SECURE ENCLAVE ACTIVE | AES-256-GCM
        </Typography>
      </Box>
    </Box>
  );
};

export default StatsCards;