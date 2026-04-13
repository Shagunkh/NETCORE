import React, { useState } from 'react';
import {
  Button,
  Menu,
  MenuItem,
  Dialog,
  DialogTitle,
  DialogContent,
  DialogActions,
  TextField,
  CircularProgress,
  Box,
  alpha,
  useTheme,
  Typography,
  ListItemIcon,
  ListItemText
} from '@mui/material';
import {
  GetApp as DownloadIcon,
  PictureAsPdf as PdfIcon,
  TableChart as CsvIcon,
  Description as ReportIcon,
  ChevronRight as ChevronRightIcon
} from '@mui/icons-material';
import api from '../services/api';

const ReportButton = () => {
  const theme = useTheme();
  const [anchorEl, setAnchorEl] = useState(null);
  const [loading, setLoading] = useState(false);

  const handleClick = (event) => {
    setAnchorEl(event.currentTarget);
  };

  const handleClose = () => {
    setAnchorEl(null);
  };

  const handleDownload = async (format) => {
    handleClose();
    setLoading(true);
    
    try {
      const response = await api.get(`/reports/daily?format=${format}`, {
        responseType: 'blob'
      });
      
      const url = window.URL.createObjectURL(new Blob([response.data]));
      const link = document.createElement('a');
      link.href = url;
      link.setAttribute('download', `SOC_ALERTS_REPORT_${new Date().toISOString().split('T')[0]}.${format}`);
      document.body.appendChild(link);
      link.click();
      link.remove();
    } catch (error) {
      console.error('Failed to download report:', error);
    } finally {
      setLoading(false);
    }
  };

  return (
    <>
      <Button
        variant="contained"
        onClick={handleClick}
        disabled={loading}
        startIcon={loading ? <CircularProgress size={16} sx={{ color: '#000' }} /> : <DownloadIcon />}
        sx={{
          background: 'linear-gradient(135deg, #00e5ff 0%, #00b2cc 100%)',
          color: '#000',
          fontWeight: 900,
          fontSize: '0.75rem',
          letterSpacing: '0.5px',
          px: 3,
          py: 0.8,
          borderRadius: '10px',
          boxShadow: '0 4px 20px rgba(0, 229, 255, 0.3)',
          '&:hover': {
             background: 'linear-gradient(135deg, #6effff 0%, #00e5ff 100%)',
             boxShadow: '0 8px 30px rgba(0, 229, 255, 0.5)',
             transform: 'translateY(-1px)'
          },
          '&.Mui-disabled': {
             background: 'rgba(255,255,255,0.05)',
             color: 'rgba(255,255,255,0.2)'
          }
        }}
      >
        GENERATE REPORT
      </Button>
      
      <Menu
        anchorEl={anchorEl}
        open={Boolean(anchorEl)}
        onClose={handleClose}
        PaperProps={{
          sx: {
            mt: 1,
            minWidth: 200,
            bgcolor: '#101827',
            backgroundImage: 'none',
            border: '1px solid rgba(255,255,255,0.08)',
            borderRadius: '12px',
            boxShadow: '0 10px 40px rgba(0,0,0,0.5)',
            '& .MuiMenuItem-root': {
               py: 1.5,
               px: 2,
               mx: 0.5,
               borderRadius: '8px',
               transition: 'all 0.2s ease',
               '&:hover': {
                  bgcolor: 'rgba(255,255,255,0.05)',
                  '& .MuiListItemIcon-root': { color: '#00e5ff' }
               }
            }
          }
        }}
      >
        <Box px={2} py={1} mb={0.5}>
           <Typography variant="caption" sx={{ color: 'rgba(255,255,255,0.3)', fontWeight: 800, letterSpacing: '1px' }}>
              SELECT EXPORT FORMAT
           </Typography>
        </Box>
        
        <MenuItem onClick={() => handleDownload('csv')}>
          <ListItemIcon sx={{ minWidth: 32, color: 'rgba(255,255,255,0.4)' }}>
            <CsvIcon fontSize="small" />
          </ListItemIcon>
          <ListItemText 
            primary="CSV Data Sheet" 
            primaryTypographyProps={{ variant: 'body2', fontWeight: 700, fontSize: '0.8rem' }}
          />
        </MenuItem>
        
        <MenuItem onClick={() => handleDownload('pdf')}>
          <ListItemIcon sx={{ minWidth: 32, color: 'rgba(255,255,255,0.4)' }}>
            <PdfIcon fontSize="small" />
          </ListItemIcon>
          <ListItemText 
            primary="Executive PDF" 
            primaryTypographyProps={{ variant: 'body2', fontWeight: 700, fontSize: '0.8rem' }}
          />
        </MenuItem>

        <Box sx={{ mt: 1, pt: 1, borderTop: '1px solid rgba(255,255,255,0.05)' }}>
           <Typography variant="caption" sx={{ px: 2, pb: 1, display: 'block', color: 'rgba(0, 229, 255, 0.4)', fontWeight: 700, fontSize: '0.6rem' }}>
              ENCRYPTED SECURE TRANSFER ACTIVE
           </Typography>
        </Box>
      </Menu>
    </>
  );
};

export default ReportButton;