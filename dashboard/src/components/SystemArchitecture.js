import React, { useEffect, useState } from 'react';
import {
  Box,
  Paper,
  Typography,
  useTheme,
  alpha,
} from '@mui/material';
import {
  Sensors as SensorsIcon,
  Timeline as TimelineIcon,
  Psychology as PsychologyIcon,
  SecurityUpdateWarning as ZeroDayIcon,
  Public as PublicIcon,
  BugReport as MitreIcon,
  PersonSearch as UebaIcon,
  Gavel as ComplianceIcon,
  Security as SiemIcon,
  AccountTree as ArchitectureIcon,
  Storage as RedisIcon,
} from '@mui/icons-material';

// --- Styled Components ---

const PipelineNode = ({ title, icon, color, delay, isActive }) => {
  return (
    <Paper
      elevation={isActive ? 8 : 2}
      sx={{
        p: 2,
        width: 180, // Fixed width for precise alignment with SVG
        textAlign: 'center',
        background: isActive ? alpha(color, 0.1) : 'rgba(16, 24, 39, 0.8)',
        backdropFilter: 'blur(10px)',
        border: `1px solid ${isActive ? color : 'rgba(255,255,255,0.05)'}`,
        boxShadow: isActive ? `0 0 20px ${alpha(color, 0.4)}` : 'none',
        borderRadius: 2,
        position: 'relative',
        zIndex: 2,
        transition: 'all 0.4s ease',
        transform: isActive ? 'scale(1.05)' : 'scale(1)',
        animation: `float 4s ease-in-out infinite`,
        animationDelay: `${delay}s`,
      }}
    >
      <Box
        sx={{
          width: 48,
          height: 48,
          borderRadius: '12px',
          background: alpha(color, 0.15),
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'center',
          mx: 'auto',
          mb: 1,
          border: `1px solid ${alpha(color, 0.5)}`,
          color: color,
        }}
      >
        {React.cloneElement(icon, { fontSize: 'medium' })}
      </Box>
      <Typography variant="subtitle2" sx={{ fontWeight: 800, color: '#fff', letterSpacing: '0.5px' }}>
        {title}
      </Typography>
    </Paper>
  );
};

const AnimatedPath = ({ startX, startY, endX, endY, color, type }) => {
  // Straight or slightly curved paths
  const pathData = type === 'curve' 
    ? `M ${startX} ${startY} C ${startX + 50} ${startY}, ${endX - 50} ${endY}, ${endX} ${endY}`
    : `M ${startX} ${startY} L ${endX} ${endY}`;

  return (
    <>
      {/* Base line */}
      <path
        d={pathData}
        fill="none"
        stroke="rgba(255,255,255,0.1)"
        strokeWidth="2"
      />
      {/* Animated glowing dash */}
      <path
        d={pathData}
        fill="none"
        stroke={color}
        strokeWidth="3"
        strokeDasharray="10 100"
        style={{
          animation: 'dash 3s linear infinite',
          filter: `drop-shadow(0 0 5px ${color})`,
        }}
      />
    </>
  );
};

const SystemArchitecture = () => {
  const theme = useTheme();
  const [pulseState, setPulseState] = useState(0);

  // Cycle the pulse to make the architecture diagram look "alive"
  useEffect(() => {
    const interval = setInterval(() => {
      setPulseState(prev => (prev + 1) % 4);
    }, 1500);
    return () => clearInterval(interval);
  }, []);

  return (
    <Box sx={{ position: 'relative', height: '80vh', minHeight: 600, w: '100%', overflow: 'hidden' }}>
      
      {/* Header */}
      <Box sx={{ position: 'absolute', top: 0, left: 0, zIndex: 10, display: 'flex', alignItems: 'center', gap: 1 }}>
        <ArchitectureIcon sx={{ color: '#00e5ff' }} />
        <Typography variant="h5" sx={{ fontWeight: 900, color: '#fff', letterSpacing: '1px' }}>
          NETCORE — COGNITIVE PIPELINE
        </Typography>
        <Typography variant="caption" sx={{ color: '#666', ml: 2, fontWeight: 700 }}>
          REAL-TIME THREAT DETECTION & RESPONSE ARCHITECTURE
        </Typography>
      </Box>

      {/* SVG Background Layer for Connective Lines */}
      {/* Note: In a real robust node-map, these paths would be calculated dynamically via refs. 
          For this layout, we use a fixed 1000x600 viewBox to establish standard relative positioning. */}
      <svg
        style={{ position: 'absolute', top: '50%', left: '50%', transform: 'translate(-50%, -50%)', width: 1000, height: 600, zIndex: 1 }}
        viewBox="0 0 1000 600"
        preserveAspectRatio="xMidYMid meet"
      >
        <defs>
          <linearGradient id="glowRed" x1="0%" y1="0%" x2="100%" y2="0%">
            <stop offset="0%" stopColor="#ff1744" stopOpacity="1" />
            <stop offset="100%" stopColor="rgba(255,23,68,0)" stopOpacity="1" />
          </linearGradient>
        </defs>

        {/* Ingestion to Message Broker */}
        <AnimatedPath startX={150} startY={160} endX={150} endY={270} color="#00e5ff" type="line" />

        {/* Message Broker to AI Engines (Split) */}
        <AnimatedPath startX={250} startY={310} endX={330} endY={160} color="#00e5ff" type="curve" />
        <AnimatedPath startX={250} startY={310} endX={330} endY={310} color="#ff9100" type="line" />
        <AnimatedPath startX={250} startY={310} endX={330} endY={460} color="#9c27b0" type="curve" />

        {/* AI Engines to Context Layer (Join/Straight line pairs) */}
        <AnimatedPath startX={510} startY={160} endX={600} endY={160} color="#00e5ff" type="line" />
        <AnimatedPath startX={510} startY={310} endX={600} endY={310} color="#ff9100" type="line" />
        <AnimatedPath startX={510} startY={460} endX={600} endY={460} color="#9c27b0" type="line" />
        
        {/* Context routing to Response layer */}
        <AnimatedPath startX={790} startY={160} endX={840} endY={235} color="#4caf50" type="curve" />
        <AnimatedPath startX={790} startY={310} endX={840} endY={235} color="#4caf50" type="curve" />
        <AnimatedPath startX={790} startY={310} endX={840} endY={385} color="#4caf50" type="curve" />
        <AnimatedPath startX={790} startY={460} endX={840} endY={385} color="#4caf50" type="curve" />

      </svg>

      {/* Nodes Container (Overlay) tightly mapping the 1000x600 coordinate space */}
      <Box 
        sx={{ 
          position: 'absolute', 
          top: '50%', left: '50%', 
          transform: 'translate(-50%, -50%)',
          width: 1000, height: 600, 
          zIndex: 2,
          pointerEvents: 'none', // Let hovers pass through if needed
          '& > *': { pointerEvents: 'auto' }
        }}
      >
        {/* COLUMN 1: INGESTION (X:100) */}
        <Box sx={{ position: 'absolute', left: 50, top: 40, width: 220, textAlign: 'center' }}>
          <Typography variant="overline" sx={{ color: '#00e5ff', fontWeight: 800 }}>INGESTION</Typography>
        </Box>
        <Box sx={{ position: 'absolute', left: 70, top: 120 }}>
          <PipelineNode title="Packet Capture" icon={<SensorsIcon />} color="#00e5ff" delay={0} isActive={pulseState === 0} />
        </Box>
        <Box sx={{ position: 'absolute', left: 70, top: 270 }}>
          <PipelineNode title="Redis Stream Core" icon={<RedisIcon />} color="#ff1744" delay={0.2} isActive={pulseState === 0 || pulseState === 1} />
        </Box>

        {/* COLUMN 2: DETECTION ENGINES (X:350) */}
        <Box sx={{ position: 'absolute', left: 320, top: 40, width: 220, textAlign: 'center' }}>
          <Typography variant="overline" sx={{ color: '#ff9100', fontWeight: 800 }}>AI DETECTION CORE</Typography>
        </Box>
        <Box sx={{ position: 'absolute', left: 340, top: 120 }}>
          <PipelineNode title="Threat Intel Feed" icon={<TimelineIcon />} color="#ff9100" delay={0.4} isActive={pulseState === 1} />
        </Box>
        <Box sx={{ position: 'absolute', left: 340, top: 270 }}>
          <PipelineNode title="LSTM Seq Model" icon={<PsychologyIcon />} color="#00e5ff" delay={0.5} isActive={pulseState === 1} />
        </Box>
        <Box sx={{ position: 'absolute', left: 340, top: 420 }}>
          <PipelineNode title="GAN Zero-Day" icon={<ZeroDayIcon />} color="#9c27b0" delay={0.6} isActive={pulseState === 1} />
        </Box>

        {/* COLUMN 3: CONTEXTUAL ENRICHMENT (X:600) */}
        <Box sx={{ position: 'absolute', left: 590, top: 40, width: 200, textAlign: 'center' }}>
          <Typography variant="overline" sx={{ color: '#4caf50', fontWeight: 800 }}>CONTEXT ENRICHMENT</Typography>
        </Box>
        <Box sx={{ position: 'absolute', left: 610, top: 120 }}>
          <PipelineNode title="Geo Map Engine" icon={<PublicIcon />} color="#00e5ff" delay={0.7} isActive={pulseState === 2} />
        </Box>
        <Box sx={{ position: 'absolute', left: 610, top: 270 }}>
          <PipelineNode title="MITRE Framework" icon={<MitreIcon />} color="#ff1744" delay={0.8} isActive={pulseState === 2} />
        </Box>
        <Box sx={{ position: 'absolute', left: 610, top: 420 }}>
          <PipelineNode title="UEBA Profiling" icon={<UebaIcon />} color="#4caf50" delay={0.9} isActive={pulseState === 2} />
        </Box>

        {/* COLUMN 4: RESPONSE & AUDIT (X:850) */}
        <Box sx={{ position: 'absolute', left: 830, top: 40, width: 200, textAlign: 'center' }}>
          <Typography variant="overline" sx={{ color: '#7c4dff', fontWeight: 800 }}>RESPONSE LAYER</Typography>
        </Box>
        <Box sx={{ position: 'absolute', left: 850, top: 195 }}>
          <PipelineNode title="Compliance Audit" icon={<ComplianceIcon />} color="#ff9100" delay={1.0} isActive={pulseState === 3} />
        </Box>
        <Box sx={{ position: 'absolute', left: 850, top: 345 }}>
          <PipelineNode title="SIEM Alerting" icon={<SiemIcon />} color="#7c4dff" delay={1.1} isActive={pulseState === 3} />
        </Box>

      </Box>

      {/* Global Animation Specs */}
      <style>
        {`
          @keyframes dash {
            to {
              stroke-dashoffset: -100;
            }
          }
          @keyframes float {
            0% { transform: translateY(0px); }
            50% { transform: translateY(-5px); }
            100% { transform: translateY(0px); }
          }
        `}
      </style>

    </Box>
  );
};

export default SystemArchitecture;
