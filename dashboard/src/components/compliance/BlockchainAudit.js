// frontend/src/components/compliance/BlockchainAudit.js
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
  Chip,
  Box,
  LinearProgress,
  IconButton,
  TextField,
  InputAdornment,
  Button,
  Card,
  CardContent,
  Grid,
  Alert,
  Tooltip
} from '@mui/material';
import {
  Refresh as RefreshIcon,
  Search as SearchIcon,
  Verified as VerifiedIcon,
  Warning as WarningIcon,
  Download as DownloadIcon,
  Block as BlockIcon
} from '@mui/icons-material';
import axios from 'axios';

const API_BASE = 'http://localhost:8000/api';

const BlockchainAudit = () => {
  const [loading, setLoading] = useState(true);
  const [events, setEvents] = useState([]);
  const [blocks, setBlocks] = useState([]);
  const [stats, setStats] = useState(null);
  const [health, setHealth] = useState(null);
  const [searchQuery, setSearchQuery] = useState('');
  const [searchResults, setSearchResults] = useState([]);
  const [searching, setSearching] = useState(false);

  useEffect(() => {
    loadData();
    const interval = setInterval(loadData, 30000);
    return () => clearInterval(interval);
  }, []);

  const loadData = async () => {
    try {
      const [eventsRes, blocksRes, statsRes, healthRes] = await Promise.all([
        axios.get(`${API_BASE}/compliance/blockchain/events?limit=50`),
        axios.get(`${API_BASE}/compliance/blockchain/blocks?limit=20`),
        axios.get(`${API_BASE}/compliance/blockchain/stats`),
        axios.get(`${API_BASE}/compliance/blockchain/health`)
      ]);
      
      setEvents(eventsRes.data);
      setBlocks(blocksRes.data);
      setStats(statsRes.data);
      setHealth(healthRes.data);
    } catch (error) {
      console.error('Failed to load blockchain data:', error);
    } finally {
      setLoading(false);
    }
  };

  const handleSearch = async () => {
    if (!searchQuery) return;
    setSearching(true);
    try {
      const res = await axios.get(`${API_BASE}/compliance/search/events?query=${searchQuery}&limit=100`);
      setSearchResults(res.data.events);
    } catch (error) {
      console.error('Search failed:', error);
    } finally {
      setSearching(false);
    }
  };

  const handleExport = async () => {
    window.open(`${API_BASE}/compliance/blockchain/export?format=csv`, '_blank');
  };

  const getEventTypeColor = (type) => {
    switch (type) {
      case 'ALERT': return '#ff1744';
      case 'BLOCK_EVENT': return '#ff9100';
      case 'CONFIG_CHANGE': return '#00e5ff';
      default: return '#888';
    }
  };

  if (loading) {
    return <LinearProgress sx={{ bgcolor: '#2a2f2f' }} />;
  }

  return (
    <Box>
      {/* Header */}
      <Paper sx={{ p: 2, mb: 2, background: 'linear-gradient(135deg, #1a2a2a 0%, #0a1a1a 100%)' }}>
        <Box display="flex" justifyContent="space-between" alignItems="center">
          <Box display="flex" alignItems="center" gap={1}>
            <BlockIcon sx={{ color: '#00e5ff', fontSize: 28 }} />
            <Typography variant="h5" sx={{ fontWeight: 'bold' }}>
              🔗 Blockchain Audit Trail
            </Typography>
            <Chip 
              label={health?.integrity_verified ? "VERIFIED" : "TAMPERED"} 
              size="small" 
              sx={{ background: health?.integrity_verified ? '#4caf50' : '#ff1744', color: '#fff' }} 
            />
          </Box>
          <Box>
            <IconButton onClick={loadData} size="small" sx={{ color: '#00e5ff' }}>
              <RefreshIcon />
            </IconButton>
            <IconButton onClick={handleExport} size="small" sx={{ color: '#00e5ff' }}>
              <DownloadIcon />
            </IconButton>
          </Box>
        </Box>
        <Typography variant="body2" sx={{ color: '#888', mt: 1 }}>
          Immutable, tamper-proof audit trail of all security events
        </Typography>
      </Paper>

      {/* Statistics Cards */}
      <Grid container spacing={2} sx={{ mb: 2 }}>
        <Grid item xs={12} sm={6} md={3}>
          <Card sx={{ background: '#1a1f1f', borderLeft: '4px solid #00e5ff' }}>
            <CardContent>
              <Typography color="text.secondary">Total Blocks</Typography>
              <Typography variant="h3">{stats?.total_blocks || 0}</Typography>
            </CardContent>
          </Card>
        </Grid>
        <Grid item xs={12} sm={6} md={3}>
          <Card sx={{ background: '#1a1f1f', borderLeft: '4px solid #ff1744' }}>
            <CardContent>
              <Typography color="text.secondary">Total Events</Typography>
              <Typography variant="h3">{stats?.total_events || 0}</Typography>
            </CardContent>
          </Card>
        </Grid>
        <Grid item xs={12} sm={6} md={3}>
          <Card sx={{ background: '#1a1f1f', borderLeft: '4px solid #ff9100' }}>
            <CardContent>
              <Typography color="text.secondary">Pending Events</Typography>
              <Typography variant="h3">{stats?.pending_events || 0}</Typography>
            </CardContent>
          </Card>
        </Grid>
        <Grid item xs={12} sm={6} md={3}>
          <Card sx={{ background: '#1a1f1f', borderLeft: '4px solid #4caf50' }}>
            <CardContent>
              <Typography color="text.secondary">Event Rate</Typography>
              <Typography variant="h3">{stats?.average_events_per_block || 0}/block</Typography>
            </CardContent>
          </Card>
        </Grid>
      </Grid>

      {/* Search Bar */}
      <Paper sx={{ p: 2, mb: 2 }}>
        <Box display="flex" gap={1}>
          <TextField
            fullWidth
            size="small"
            placeholder="Search events by keyword, IP, or event type..."
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            onKeyPress={(e) => e.key === 'Enter' && handleSearch()}
            InputProps={{
              startAdornment: (
                <InputAdornment position="start">
                  <SearchIcon />
                </InputAdornment>
              ),
            }}
          />
          <Button variant="contained" onClick={handleSearch} disabled={searching}>
            {searching ? 'Searching...' : 'Search'}
          </Button>
        </Box>
      </Paper>

      {/* Search Results */}
      {searchResults.length > 0 && (
        <Paper sx={{ p: 2, mb: 2 }}>
          <Typography variant="h6" gutterBottom>
            Search Results ({searchResults.length})
          </Typography>
          <TableContainer>
            <Table size="small">
              <TableHead>
                <TableRow>
                  <TableCell>Timestamp</TableCell>
                  <TableCell>Event Type</TableCell>
                  <TableCell>Details</TableCell>
                </TableRow>
              </TableHead>
              <TableBody>
                {searchResults.map((event, idx) => (
                  <TableRow key={idx}>
                    <TableCell>{new Date(event.timestamp).toLocaleString()}</TableCell>
                    <TableCell>
                      <Chip 
                        label={event.event_type} 
                        size="small" 
                        sx={{ background: getEventTypeColor(event.event_type), color: '#fff' }} 
                      />
                    </TableCell>
                    <TableCell>
                      <Typography variant="body2" sx={{ fontFamily: 'monospace', fontSize: '0.75rem' }}>
                        {JSON.stringify(event.data, null, 2).substring(0, 100)}
                      </Typography>
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </TableContainer>
        </Paper>
      )}

      {/* Recent Blocks */}
      <Paper sx={{ p: 2, mb: 2 }}>
        <Typography variant="h6" gutterBottom>
          Recent Blocks
        </Typography>
        <TableContainer>
          <Table size="small">
            <TableHead>
              <TableRow>
                <TableCell>Block #</TableCell>
                <TableCell>Timestamp</TableCell>
                <TableCell>Events</TableCell>
                <TableCell>Hash</TableCell>
                <TableCell>Previous Hash</TableCell>
              </TableRow>
            </TableHead>
            <TableBody>
              {blocks.map((block) => (
                <TableRow key={block.index}>
                  <TableCell>{block.index}</TableCell>
                  <TableCell>{new Date(block.timestamp).toLocaleString()}</TableCell>
                  <TableCell>{block.data?.event_count || 0}</TableCell>
                  <TableCell>
                    <Tooltip title={block.hash}>
                      <Typography variant="caption" sx={{ fontFamily: 'monospace' }}>
                        {block.hash?.substring(0, 16)}...
                      </Typography>
                    </Tooltip>
                  </TableCell>
                  <TableCell>
                    <Tooltip title={block.previous_hash}>
                      <Typography variant="caption" sx={{ fontFamily: 'monospace' }}>
                        {block.previous_hash?.substring(0, 16)}...
                      </Typography>
                    </Tooltip>
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </TableContainer>
      </Paper>

      {/* Recent Events */}
      <Paper sx={{ p: 2 }}>
        <Typography variant="h6" gutterBottom>
          Recent Events
        </Typography>
        <TableContainer>
          <Table size="small">
            <TableHead>
              <TableRow>
                <TableCell>Timestamp</TableCell>
                <TableCell>Event Type</TableCell>
                <TableCell>Details</TableCell>
              </TableRow>
            </TableHead>
            <TableBody>
              {events.slice(0, 20).map((event, idx) => (
                <TableRow key={idx}>
                  <TableCell>{new Date(event.timestamp).toLocaleString()}</TableCell>
                  <TableCell>
                    <Chip 
                      label={event.event_type} 
                      size="small" 
                      sx={{ background: getEventTypeColor(event.event_type), color: '#fff' }} 
                    />
                  </TableCell>
                  <TableCell>
                    <Typography variant="body2" sx={{ fontFamily: 'monospace', fontSize: '0.75rem' }}>
                      {JSON.stringify(event.data, null, 2).substring(0, 150)}
                    </Typography>
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </TableContainer>
      </Paper>

      {/* Integrity Warning */}
      {!health?.integrity_verified && (
        <Alert severity="error" sx={{ mt: 2 }}>
          <strong>⚠️ BLOCKCHAIN TAMPERED!</strong> The audit trail has been compromised. Immediate investigation required.
        </Alert>
      )}
    </Box>
  );
};

export default BlockchainAudit;