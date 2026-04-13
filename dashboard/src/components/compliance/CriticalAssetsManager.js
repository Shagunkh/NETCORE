// frontend/src/components/compliance/CriticalAssetsManager.js
import React, { useState, useEffect } from 'react';
import {
  Paper,
  Typography,
  Table,
  TableBody,
  TableCell,
  TableContainer,
  TableHead,
  TableRow,
  Button,
  IconButton,
  Dialog,
  DialogTitle,
  DialogContent,
  DialogActions,
  TextField,
  Select,
  MenuItem,
  Chip,
  Box,
  Alert,
  LinearProgress,
  Tooltip
} from '@mui/material';
import {
  Add as AddIcon,
  Delete as DeleteIcon,
  Refresh as RefreshIcon,
  AutoAwesome as AutoIcon,
  Edit as EditIcon
} from '@mui/icons-material';
import axios from 'axios';

const API_BASE = 'http://localhost:8000/api';

const CriticalAssetsManager = () => {
  const [loading, setLoading] = useState(true);
  const [assets, setAssets] = useState([]);
  const [autoDiscovered, setAutoDiscovered] = useState([]);
  const [openAddDialog, setOpenAddDialog] = useState(false);
  const [openAutoDialog, setOpenAutoDialog] = useState(false);
  const [newAsset, setNewAsset] = useState({ ip: '', type: 'database_servers', name: '' });

  useEffect(() => {
    loadAssets();
  }, []);

  const loadAssets = async () => {
    try {
      const [assetsRes] = await Promise.all([
        axios.get(`${API_BASE}/compliance/critical-assets`)
      ]);
      setAssets(assetsRes.data);
    } catch (error) {
      console.error('Failed to load assets:', error);
    } finally {
      setLoading(false);
    }
  };

  const handleAutoDiscover = async () => {
    try {
      const res = await axios.get(`${API_BASE}/compliance/auto-discover`);
      setAutoDiscovered(res.data);
      setOpenAutoDialog(true);
    } catch (error) {
      console.error('Auto-discover failed:', error);
    }
  };

  const handleAddAsset = async () => {
    try {
      await axios.post(`${API_BASE}/compliance/critical-assets`, newAsset);
      setOpenAddDialog(false);
      setNewAsset({ ip: '', type: 'database_servers', name: '' });
      loadAssets();
    } catch (error) {
      console.error('Failed to add asset:', error);
    }
  };

  const handleAddAutoDiscovered = async (ip, type) => {
    try {
      await axios.post(`${API_BASE}/compliance/critical-assets`, { ip, asset_type: type, name: `Auto-${ip}` });
      loadAssets();
    } catch (error) {
      console.error('Failed to add auto-discovered asset:', error);
    }
  };

  const handleRemoveAsset = async (ip, type) => {
    try {
      await axios.delete(`${API_BASE}/compliance/critical-assets/${ip}?asset_type=${type}`);
      loadAssets();
    } catch (error) {
      console.error('Failed to remove asset:', error);
    }
  };

  if (loading) {
    return <LinearProgress sx={{ bgcolor: '#2a2f2f' }} />;
  }

  return (
    <Paper sx={{ p: 2 }}>
      <Box display="flex" justifyContent="space-between" alignItems="center" mb={2}>
        <Typography variant="h6">Critical Assets Management</Typography>
        <Box>
          <Button 
            variant="outlined" 
            startIcon={<AutoIcon />} 
            onClick={handleAutoDiscover}
            sx={{ mr: 1 }}
          >
            Auto-Discover
          </Button>
          <Button variant="contained" startIcon={<AddIcon />} onClick={() => setOpenAddDialog(true)}>
            Add Manual
          </Button>
        </Box>
      </Box>

      <TableContainer>
        <Table size="small">
          <TableHead>
            <TableRow>
              <TableCell>IP Address</TableCell>
              <TableCell>Name</TableCell>
              <TableCell>Type</TableCell>
              <TableCell>Added By</TableCell>
              <TableCell>Added At</TableCell>
              <TableCell>Actions</TableCell>
            </TableRow>
          </TableHead>
          <TableBody>
            {assets.length === 0 ? (
              <TableRow>
                <TableCell colSpan={6} align="center">
                  <Typography color="text.secondary">No critical assets configured</Typography>
                </TableCell>
              </TableRow>
            ) : (
              assets.map((asset) => (
                <TableRow key={asset.ip}>
                  <TableCell>
                    <Typography fontFamily="monospace">{asset.ip}</Typography>
                  </TableCell>
                  <TableCell>{asset.name}</TableCell>
                  <TableCell>
                    <Chip label={asset.type.replace('_', ' ')} size="small" />
                  </TableCell>
                  <TableCell>{asset.added_by}</TableCell>
                  <TableCell>{new Date(asset.added_at).toLocaleString()}</TableCell>
                  <TableCell>
                    <Tooltip title="Remove Asset">
                      <IconButton size="small" color="error" onClick={() => handleRemoveAsset(asset.ip, asset.type)}>
                        <DeleteIcon />
                      </IconButton>
                    </Tooltip>
                  </TableCell>
                </TableRow>
              ))
            )}
          </TableBody>
        </Table>
      </TableContainer>

      {/* Add Asset Dialog */}
      <Dialog open={openAddDialog} onClose={() => setOpenAddDialog(false)} maxWidth="sm" fullWidth>
        <DialogTitle>Add Critical Asset</DialogTitle>
        <DialogContent>
          <TextField
            fullWidth
            label="IP Address"
            value={newAsset.ip}
            onChange={(e) => setNewAsset({ ...newAsset, ip: e.target.value })}
            margin="normal"
            placeholder="10.180.203.100"
          />
          <TextField
            fullWidth
            label="Name"
            value={newAsset.name}
            onChange={(e) => setNewAsset({ ...newAsset, name: e.target.value })}
            margin="normal"
            placeholder="Payment Database Server"
          />
          <Select
            fullWidth
            value={newAsset.type}
            onChange={(e) => setNewAsset({ ...newAsset, type: e.target.value })}
            margin="dense"
            sx={{ mt: 2 }}
          >
            <MenuItem value="database_servers">Database Server</MenuItem>
            <MenuItem value="web_servers">Web Server</MenuItem>
            <MenuItem value="authentication_servers">Authentication Server</MenuItem>
            <MenuItem value="sensitive_data_servers">Sensitive Data Server</MenuItem>
            <MenuItem value="payment_servers">Payment Server</MenuItem>
          </Select>
        </DialogContent>
        <DialogActions>
          <Button onClick={() => setOpenAddDialog(false)}>Cancel</Button>
          <Button onClick={handleAddAsset} variant="contained">Add</Button>
        </DialogActions>
      </Dialog>

      {/* Auto-Discovered Assets Dialog */}
      <Dialog open={openAutoDialog} onClose={() => setOpenAutoDialog(false)} maxWidth="md" fullWidth>
        <DialogTitle>Auto-Discovered Assets</DialogTitle>
        <DialogContent>
          {Object.entries(autoDiscovered).map(([type, ips]) => (
            ips.length > 0 && (
              <Box key={type} sx={{ mb: 2 }}>
                <Typography variant="subtitle1" sx={{ color: '#00e5ff', mb: 1 }}>
                  {type.replace('_', ' ').toUpperCase()}
                </Typography>
                {ips.map((ip) => (
                  <Box key={ip} display="flex" justifyContent="space-between" alignItems="center" sx={{ mb: 1, p: 1, bgcolor: '#1a1f1f', borderRadius: 1 }}>
                    <Typography fontFamily="monospace">{ip}</Typography>
                    <Button size="small" variant="outlined" onClick={() => handleAddAutoDiscovered(ip, type)}>
                      Add to Assets
                    </Button>
                  </Box>
                ))}
              </Box>
            )
          ))}
          {Object.values(autoDiscovered).every(arr => arr.length === 0) && (
            <Alert severity="info">No assets auto-discovered. Run network capture to generate data.</Alert>
          )}
        </DialogContent>
        <DialogActions>
          <Button onClick={() => setOpenAutoDialog(false)}>Close</Button>
        </DialogActions>
      </Dialog>
    </Paper>
  );
};

export default CriticalAssetsManager;