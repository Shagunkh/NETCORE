import React from 'react';
import {
  Drawer,
  List,
  ListItem,
  ListItemButton,
  ListItemIcon,
  ListItemText,
  Box,
  Typography,
  IconButton,
  Divider,
  alpha,
  useTheme,
  Avatar,
  Tooltip
} from '@mui/material';
import {
  Warning as WarningIcon,
  Map as MapIcon,
  Timeline as TimelineIcon,
  Biotech as BiotechIcon,
  Lock as LockIcon,
  BugReport as BugReportIcon,
  Person as PersonIcon,
  Assessment as ComplianceIcon,
  NetworkCheck as NetworkIcon,
  ChevronLeft as ChevronLeftIcon,
  ChevronRight as ChevronRightIcon,
  Shield as ShieldIcon,
  RadioButtonChecked as StatusIcon,
  EnhancedEncryption as EncryptionIcon,
  AccountTree as AccountTreeIcon
} from '@mui/icons-material';

const sidebarWidth = 280;

const menuItems = [
  { text: 'THREAT CENTER', icon: <WarningIcon />, value: 0, color: '#ff1744' },
  { text: 'BATTLE MAP', icon: <MapIcon />, value: 1, color: '#00e5ff' },
  { text: 'THREAT INTEL', icon: <TimelineIcon />, value: 2, color: '#ff9100' },
  { text: 'RESEARCH / GAN', icon: <BiotechIcon />, value: 3, color: '#9c27b0' },
  { text: 'ZERO-TRUST', icon: <LockIcon />, value: 4, color: '#00e5ff' },
  { text: 'MITRE MATRIX', icon: <BugReportIcon />, value: 5, color: '#ff1744' },
  { text: 'IDENTITY / UEBA', icon: <PersonIcon />, value: 6, color: '#4caf50' },
  { text: 'COMPLIANCE', icon: <ComplianceIcon />, value: 7, color: '#ff9100' },
  { text: 'DNS SECURITY', icon: <NetworkIcon />, value: 8, color: '#00e5ff' },
  { text: 'CRYPTO AUDIT', icon: <EncryptionIcon />, value: 9, color: '#7c4dff' },
  { text: 'ARCHITECTURE', icon: <AccountTreeIcon />, value: 10, color: '#ff1744' },
];

const Sidebar = ({ open, toggleDrawer, tabValue, onChange }) => {
  const theme = useTheme();

  return (
    <Drawer
      variant="permanent"
      open={open}
      sx={{
        width: open ? sidebarWidth : 80,
        flexShrink: 0,
        whiteSpace: 'nowrap',
        boxSizing: 'border-box',
        '& .MuiDrawer-paper': {
          width: open ? sidebarWidth : 80,
          transition: theme.transitions.create('width', {
            easing: theme.transitions.easing.sharp,
            duration: theme.transitions.duration.enteringScreen,
          }),
          overflowX: 'hidden',
          backgroundColor: '#080c14',
          backgroundImage: 'linear-gradient(180deg, rgba(16, 24, 39, 0.9) 0%, rgba(8, 12, 20, 0.95) 100%)',
          backdropFilter: 'blur(20px)',
          borderRight: '1px solid rgba(255, 255, 255, 0.05)',
          boxShadow: '10px 0 40px rgba(0,0,0,0.8)',
        },
      }}
    >
      <Box sx={{ 
        display: 'flex', 
        alignItems: 'center', 
        justifyContent: open ? 'space-between' : 'center',
        padding: theme.spacing(3, 2),
        minHeight: 80,
      }}>
        {open && (
          <Box display="flex" alignItems="center" gap={1.5} ml={1}>
            <Box sx={{ 
              width: 32, 
              height: 32, 
              borderRadius: '10px', 
              bgcolor: alpha('#00e5ff', 0.1),
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'center',
              border: '1px solid rgba(0, 229, 255, 0.3)',
              boxShadow: '0 0 15px rgba(0, 229, 255, 0.2)'
            }}>
              <ShieldIcon sx={{ color: '#00e5ff', fontSize: 20 }} />
            </Box>
            <Box>
              <Typography variant="h6" sx={{ 
                fontWeight: 900, 
                letterSpacing: '1.5px',
                color: '#fff',
                fontSize: '1.1rem',
                fontFamily: '"Outfit", sans-serif',
                lineHeight: 1
              }}>
                NETCORE
              </Typography>
              <Typography variant="caption" sx={{ color: 'rgba(0, 229, 255, 0.6)', fontWeight: 800, fontSize: '0.55rem', letterSpacing: '1.5px' }}>
                COGNITIVE THREAT FRAMEWORK
              </Typography>
            </Box>
          </Box>
        )}
        <IconButton onClick={toggleDrawer} sx={{ 
          color: 'rgba(255, 255, 255, 0.3)',
          bgcolor: 'rgba(255,255,255,0.02)',
          '&:hover': { bgcolor: 'rgba(255,255,255,0.05)', color: '#00e5ff' }
        }}>
          {open ? <ChevronLeftIcon /> : <ChevronRightIcon />}
        </IconButton>
      </Box>

      <Divider sx={{ mx: 2, borderColor: 'rgba(255, 255, 255, 0.05)' }} />

      <List sx={{ mt: 3, px: 2 }}>
        {menuItems.map((item) => (
          <ListItem key={item.text} disablePadding sx={{ display: 'block', mb: 1 }}>
            <Tooltip title={!open ? item.text : ""} placement="right" arrow>
              <ListItemButton
                onClick={() => onChange(null, item.value)}
                sx={{
                  minHeight: 52,
                  justifyContent: open ? 'initial' : 'center',
                  px: 2,
                  borderRadius: '14px',
                  position: 'relative',
                  backgroundColor: tabValue === item.value ? alpha(item.color, 0.08) : 'transparent',
                  border: '1px solid',
                  borderColor: tabValue === item.value ? alpha(item.color, 0.2) : 'transparent',
                  '&:hover': {
                    backgroundColor: alpha(item.color, 0.05),
                    borderColor: alpha(item.color, 0.1),
                    '& .MuiListItemIcon-root': {
                      color: item.color,
                      transform: 'scale(1.1)',
                    }
                  },
                  transition: 'all 0.3s cubic-bezier(0.4, 0, 0.2, 1)',
                }}
              >
                {tabValue === item.value && (
                  <Box sx={{ 
                    position: 'absolute', 
                    left: 0, width: 4, height: 24, 
                    bgcolor: item.color, 
                    borderRadius: '0 4px 4px 0',
                    boxShadow: `0 0 15px ${item.color}`
                  }} />
                )}
                
                <ListItemIcon
                  sx={{
                    minWidth: 0,
                    mr: open ? 2 : 'auto',
                    justifyContent: 'center',
                    color: tabValue === item.value ? item.color : 'rgba(255,255,255,0.3)',
                    transition: 'all 0.3s ease',
                  }}
                >
                  {React.cloneElement(item.icon, { sx: { fontSize: 22 } })}
                </ListItemIcon>
                
                <ListItemText 
                  primary={item.text} 
                  sx={{ 
                    opacity: open ? 1 : 0,
                    m: 0,
                    '& .MuiTypography-root': {
                      fontSize: '0.8rem',
                      fontWeight: tabValue === item.value ? 800 : 600,
                      fontFamily: '"Outfit", sans-serif',
                      color: tabValue === item.value ? '#fff' : 'rgba(255,255,255,0.4)',
                      letterSpacing: '0.5px',
                    }
                  }} 
                />
              </ListItemButton>
            </Tooltip>
          </ListItem>
        ))}
      </List>

      <Box sx={{ flexGrow: 1 }} />

      {open && (
        <Box sx={{ 
          m: 2,
          p: 2.5,
          borderRadius: '20px',
          background: 'rgba(255, 255, 255, 0.02)',
          border: '1px solid rgba(255, 255, 255, 0.05)',
          position: 'relative',
          overflow: 'hidden'
        }}>
          <Box sx={{ 
            position: 'absolute', top: -10, right: -10, 
            width: 60, height: 60, borderRadius: '50%', 
            background: 'radial-gradient(circle, rgba(0, 229, 255, 0.1) 0%, transparent 70%)',
            pointerEvents: 'none'
          }} />
          
          <Box display="flex" alignItems="center" gap={1.5} mb={2}>
             <Avatar 
               sx={{ 
                 width: 32, height: 32, 
                 bgcolor: alpha('#00e5ff', 0.1),
                 color: '#00e5ff',
                 border: '1px solid rgba(0, 229, 255, 0.2)',
                 fontSize: '0.8rem',
                 fontWeight: 800
               }}
             >
               SK
             </Avatar>
             <Box>
                <Typography variant="caption" sx={{ color: 'rgba(255, 255, 255, 0.3)', fontWeight: 800, fontSize: '0.6rem', letterSpacing: '1px' }}>
                  OPERATOR_ID: 704
                </Typography>
                <Typography variant="body2" sx={{ color: '#fff', fontWeight: 800, fontSize: '0.8rem' }}>
                  Shagun Khandelwal
                </Typography>
             </Box>
          </Box>
          
          <Divider sx={{ borderColor: 'rgba(255, 255, 255, 0.05)', mb: 2 }} />
          
          <Box display="flex" alignItems="center" justifyContent="space-between">
            <Box display="flex" alignItems="center" gap={1}>
              <StatusIcon sx={{ fontSize: 10, color: '#00e676', boxShadow: '0 0 10px #00e676' }} />
              <Typography variant="caption" sx={{ color: '#00e676', fontWeight: 900, fontSize: '0.65rem' }}>AUTHORIZED</Typography>
            </Box>
            <Typography variant="caption" sx={{ color: 'rgba(255,255,255,0.2)', fontWeight: 800, fontSize: '0.6rem' }}>LVL_4</Typography>
          </Box>
        </Box>
      )}
    </Drawer>
  );
};

export default Sidebar;

