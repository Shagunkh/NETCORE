import React, { useState } from 'react';
import {
  Container,
  Grid,
  AppBar,
  Toolbar,
  Typography,
  Box,
  CssBaseline,
  ThemeProvider,
  createTheme,
  Paper,
  alpha,
  Chip,
  IconButton,
  Button,
  useTheme
} from '@mui/material';
import {
  Security as SecurityIcon,
  Map as MapIcon,
  Timeline as TimelineIcon,
  Warning as WarningIcon,
  Dashboard as DashboardIcon,
  Shield as ShieldIcon,
  Bolt as BoltIcon,
  OnlinePrediction as OnlineIcon,
  Biotech as BiotechIcon,
  Lock as LockIcon,
  BugReport as BugReportIcon,
  Person as PersonIcon,
  Assessment as ComplianceIcon,
  NetworkCheck as NetworkIcon,
  NotificationsActive as AlertIcon,
  Logout as LogoutIcon,
  Settings as SettingsIcon,
  Refresh as RefreshIcon
} from '@mui/icons-material';

import AlertFeed from './components/AlertFeed';
import StatsCards from './components/StatsCards';
import ThreatChart from './components/ThreatChart';
import TopIPs from './components/TopIPs';
import BlockedIPs from './components/BlockedIPs';
import ReportButton from './components/ReportButton';
import ThreatIntelIPs from './components/ThreatIntelIPs';
import AttackMap3D from './components/AttackMap3D';
import AttackMap from './components/AttackMap';
import Phase1Dashboard from './components/Phase1Dashboard';
import MITREMatrix from './components/MITREMatrix';
import UEBADashboard from './components/UEBADashboard';
import ComplianceDashboard from './components/compliance/ComplianceDashboard';
import DNSDashboard from './components/DNSDashboard';
import Sidebar from './components/Sidebar';
import GANZeroDay from './components/GANZeroDay';
import CryptoMonitor from './components/CryptoMonitor';
import SystemArchitecture from './components/SystemArchitecture';

// Clean, Premium SOC Dark Theme
const theme = createTheme({
  palette: {
    mode: 'dark',
    primary: {
      main: '#00e5ff',
      light: '#6effff',
      dark: '#00b2cc',
      contrastText: '#000000',
    },
    secondary: {
      main: '#ff1744',
      light: '#ff616f',
      dark: '#c4001d',
      contrastText: '#ffffff',
    },
    background: {
      default: '#080c14',
      paper: '#101827',
    },
    text: {
      primary: '#ffffff',
      secondary: 'rgba(255, 255, 255, 0.7)',
    },
    divider: 'rgba(255, 255, 255, 0.08)',
  },
  typography: {
    fontFamily: '"Outfit", "Inter", sans-serif',
    h4: {
      fontWeight: 800,
      letterSpacing: '-0.5px',
      fontFamily: '"Outfit", sans-serif',
    },
    h6: {
      fontWeight: 700,
      fontSize: '1.1rem',
      letterSpacing: '0.2px',
    },
    button: {
      textTransform: 'none',
      fontWeight: 600,
    },
  },
  shape: {
    borderRadius: 12,
  },
  components: {
    MuiCssBaseline: {
      styleOverrides: {
        body: {
          scrollbarWidth: 'thin',
          scrollbarColor: '#2a2f2f #0a0f0f',
          '&::-webkit-scrollbar': {
            width: '6px',
            height: '6px',
          },
          '&::-webkit-scrollbar-thumb': {
            background: 'rgba(0, 229, 255, 0.2)',
            borderRadius: '10px',
            '&:hover': {
              background: 'rgba(0, 229, 255, 0.4)',
            },
          },
        },
      },
    },
    MuiPaper: {
      styleOverrides: {
        root: {
          backgroundImage: 'none',
          backgroundColor: 'rgba(16, 24, 39, 0.7)',
          backdropFilter: 'blur(10px)',
          border: '1px solid rgba(255, 255, 255, 0.05)',
          boxShadow: '0 8px 32px rgba(0, 0, 0, 0.4)',
          transition: 'all 0.3s cubic-bezier(0.4, 0, 0.2, 1)',
          '&:hover': {
            borderColor: 'rgba(0, 229, 255, 0.2)',
            boxShadow: '0 12px 48px rgba(0, 229, 255, 0.1)',
          },
        },
      },
    },
    MuiButton: {
      styleOverrides: {
        root: {
          borderRadius: 8,
          padding: '8px 16px',
        },
        containedPrimary: {
          boxShadow: '0 4px 14px 0 rgba(0, 229, 255, 0.39)',
          '&:hover': {
            boxShadow: '0 6px 20px rgba(0, 229, 255, 0.5)',
          },
        },
      },
    },
    MuiChip: {
      styleOverrides: {
        root: {
          borderRadius: 6,
          fontWeight: 700,
          fontFamily: '"JetBrains Mono", monospace',
        },
      },
    },
  },
});

function App() {
  const [tabValue, setTabValue] = useState(0);
  const [sidebarOpen, setSidebarOpen] = useState(true);
  const [mapView, setMapView] = useState('3d'); // '3d' or '2d'

  const handleTabChange = (event, newValue) => {
    setTabValue(newValue);
  };

  const toggleSidebar = () => {
    setSidebarOpen(!sidebarOpen);
  };

  return (
    <ThemeProvider theme={theme}>
      <CssBaseline />
      
      <Box sx={{ display: 'flex', minHeight: '100vh', bgcolor: 'background.default' }}>
        {/* Sidebar Navigation */}
        <Sidebar 
          open={sidebarOpen} 
          toggleDrawer={toggleSidebar} 
          tabValue={tabValue} 
          onChange={handleTabChange} 
        />

        {/* Main Workspace */}
        <Box 
          component="main" 
          sx={{ 
            flexGrow: 1, 
            p: 0,
            transition: 'all 0.3s ease',
            overflow: 'hidden',
          }}
        >
          {/* Enhanced Topbar */}
          <AppBar 
            position="sticky" 
            elevation={0}
            sx={{ 
              background: alpha('#080c14', 0.8),
              backdropFilter: 'blur(12px)',
              borderBottom: '1px solid rgba(255, 255, 255, 0.05)',
              zIndex: (theme) => theme.zIndex.drawer - 1,
            }}
          >
            <Toolbar sx={{ justifyContent: 'space-between' }}>
              <Box display="flex" alignItems="center" gap={3}>
                <Typography variant="h6" sx={{ 
                  fontWeight: 800, 
                  color: '#fff',
                  fontFamily: '"Outfit", sans-serif',
                  display: 'flex',
                  alignItems: 'center',
                  gap: 1.5
                }}>
                  <Box sx={{ 
                    width: 32, 
                    height: 32, 
                    borderRadius: '8px', 
                    background: 'linear-gradient(135deg, #00e5ff 0%, #00b2cc 100%)',
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'center',
                    boxShadow: '0 0 15px rgba(0, 229, 255, 0.4)'
                  }}>
                    <SecurityIcon sx={{ color: '#000', fontSize: 20 }} />
                  </Box>
                  <Box>
                    <Box sx={{ fontWeight: 900, fontSize: '1.1rem', letterSpacing: '2px', lineHeight: 1, color: '#fff', fontFamily: '"Outfit", sans-serif' }}>
                      NETCORE
                    </Box>
                    <Box sx={{ fontSize: '0.55rem', color: 'rgba(0,229,255,0.6)', fontWeight: 700, letterSpacing: '0.5px', lineHeight: 1.4 }}>
                      COGNITIVE THREAT DETECTION FRAMEWORK
                    </Box>
                  </Box>
                </Typography>
                
                <Box sx={{ display: 'flex', gap: 1, ml: 2 }}>
                  <Chip 
                    label="LIVE" 
                    size="small" 
                    sx={{ 
                      bgcolor: alpha('#4caf50', 0.1), 
                      color: '#4caf50', 
                      border: '1px solid #4caf50',
                      '& .MuiChip-label': { px: 1 }
                    }} 
                  />
                  <Typography variant="caption" sx={{ color: 'rgba(255,255,255,0.4)', alignSelf: 'center', ml: 1 }}>
                    <RefreshIcon sx={{ fontSize: 14, verticalAlign: 'middle', mr: 0.5, animation: 'spin 4s linear infinite' }} />
                    UPDATING REAL-TIME
                  </Typography>
                </Box>
              </Box>

              <Box display="flex" alignItems="center" gap={2}>
                <Box sx={{ 
                  display: 'flex', 
                  alignItems: 'center', 
                  gap: 1, 
                  px: 2, 
                  py: 0.5, 
                  borderRadius: '20px', 
                  bgcolor: 'rgba(255,255,255,0.03)',
                  border: '1px solid rgba(255,255,255,0.05)'
                }}>
                  <Box sx={{ width: 8, height: 8, borderRadius: '50%', bgcolor: '#4caf50', boxShadow: '0 0 8px #4caf50' }} />
                  <Typography variant="caption" sx={{ color: '#4caf50', fontWeight: 700, letterSpacing: '0.5px' }}>
                    SYSTEM: OPTIMAL
                  </Typography>
                </Box>
                
                <ReportButton />
                
                <IconButton size="small" sx={{ color: 'rgba(255,255,255,0.6)' }}>
                  <SettingsIcon />
                </IconButton>
                <IconButton size="small" sx={{ color: 'rgba(255,255,255,0.6)' }}>
                  <LogoutIcon />
                </IconButton>
              </Box>
            </Toolbar>
          </AppBar>

          {/* Page Content */}
          <Container maxWidth="xl" sx={{ mt: 3, mb: 4 }}>
            {/* Real-time stats marquee area (Optional, can be removed for cleaner look) */}
            <Box sx={{ mb: 3 }}>
              <StatsCards />
            </Box>

            {/* Content Modules */}
            <Box sx={{ transition: 'all 0.3s ease' }}>
              {tabValue === 0 && (
                <Grid container spacing={3}>
                  <Grid item xs={12} md={8}>
                    <ThreatChart />
                  </Grid>
                  <Grid item xs={12} md={4}>
                    <TopIPs />
                  </Grid>
                  <Grid item xs={12} md={6}>
                    <BlockedIPs />
                  </Grid>
                  <Grid item xs={12} md={6}>
                    <AlertFeed />
                  </Grid>
                </Grid>
              )}

              {tabValue === 1 && (
                <Box>
                  {/* Map Toggle */}
                  <Box display="flex" justifyContent="flex-end" mb={2} gap={1}>
                    <Button
                      size="small"
                      onClick={() => setMapView('3d')}
                      variant={mapView === '3d' ? 'contained' : 'outlined'}
                      sx={{
                        fontWeight: 800, fontSize: '0.7rem', borderRadius: '8px',
                        bgcolor: mapView === '3d' ? '#00e5ff' : 'transparent',
                        color: mapView === '3d' ? '#000' : 'rgba(255,255,255,0.5)',
                        borderColor: 'rgba(0,229,255,0.3)',
                        '&:hover': { bgcolor: mapView === '3d' ? '#6effff' : 'rgba(0,229,255,0.05)' }
                      }}
                    >
                      🌐 3D Globe
                    </Button>
                    <Button
                      size="small"
                      onClick={() => setMapView('2d')}
                      variant={mapView === '2d' ? 'contained' : 'outlined'}
                      sx={{
                        fontWeight: 800, fontSize: '0.7rem', borderRadius: '8px',
                        bgcolor: mapView === '2d' ? '#00e5ff' : 'transparent',
                        color: mapView === '2d' ? '#000' : 'rgba(255,255,255,0.5)',
                        borderColor: 'rgba(0,229,255,0.3)',
                        '&:hover': { bgcolor: mapView === '2d' ? '#6effff' : 'rgba(0,229,255,0.05)' }
                      }}
                    >
                      🗺️ 2D Map
                    </Button>
                  </Box>
                  {mapView === '3d' ? <AttackMap3D /> : <AttackMap />}
                </Box>
              )}
              {tabValue === 2 && <ThreatIntelIPs />}
              {tabValue === 3 && <GANZeroDay />}
              {tabValue === 4 && <Phase1Dashboard />}
              {tabValue === 5 && <MITREMatrix />}
              {tabValue === 6 && <UEBADashboard />}
              {tabValue === 7 && <ComplianceDashboard />}
              {tabValue === 8 && <DNSDashboard />}
              {tabValue === 9 && <CryptoMonitor />}
              {tabValue === 10 && <SystemArchitecture />}
            </Box>
          </Container>
        </Box>
      </Box>

      {/* Global Scoped Styles */}
      <style>
        {`
          @keyframes spin {
            from { transform: rotate(0deg); }
            to { transform: rotate(360deg); }
          }
          
          @keyframes pulse-glow {
            0% { box-shadow: 0 0 5px rgba(0, 229, 255, 0.4); }
            50% { box-shadow: 0 0 20px rgba(0, 229, 255, 0.6); }
            100% { box-shadow: 0 0 5px rgba(0, 229, 255, 0.4); }
          }
        `}
      </style>
    </ThemeProvider>
  );
}

export default App;