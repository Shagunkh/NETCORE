import React, { useState, useEffect, useRef } from 'react';
import {
  Paper,
  Typography,
  Box,
  FormControl,
  Select,
  MenuItem,
  CircularProgress,
  Slider,
  IconButton,
  Chip,
  alpha,
  useTheme,
  Tooltip,
  Alert
} from '@mui/material';
import {
  Refresh as RefreshIcon,
  Public as PublicIcon,
  ZoomIn as ZoomInIcon,
  ZoomOut as ZoomOutIcon,
  CenterFocusStrong as CenterIcon,
  LocationOn as LocationIcon,
  Science as ScienceIcon
} from '@mui/icons-material';
import { MapContainer, TileLayer, CircleMarker, Popup, useMap } from 'react-leaflet';
import L from 'leaflet';
import 'leaflet/dist/leaflet.css';
import 'leaflet-defaulticon-compatibility/dist/leaflet-defaulticon-compatibility.css';
import 'leaflet-defaulticon-compatibility';
import api from '../services/api';

// Fix for default markers in React-Leaflet
delete L.Icon.Default.prototype._getIconUrl;
L.Icon.Default.mergeOptions({
  iconRetinaUrl: require('leaflet/dist/images/marker-icon-2x.png'),
  iconUrl: require('leaflet/dist/images/marker-icon.png'),
  shadowUrl: require('leaflet/dist/images/marker-shadow.png'),
});

// Custom map controls component
function MapControls() {
  const map = useMap();
  
  return (
    <Box
      sx={{
        position: 'absolute',
        top: 10,
        right: 10,
        zIndex: 1000,
        display: 'flex',
        flexDirection: 'column',
        gap: 0.5,
        background: 'rgba(10,15,15,0.9)',
        backdropFilter: 'blur(5px)',
        border: '1px solid #2a2f2f',
        borderRadius: 1,
        padding: 0.5,
        boxShadow: '0 4px 20px rgba(0,0,0,0.5)',
      }}
    >
      <Tooltip title="Zoom In">
        <IconButton
          size="small"
          onClick={() => map.setZoom(map.getZoom() + 1)}
          sx={{
            color: '#00e5ff',
            '&:hover': {
              background: 'rgba(0,229,255,0.1)',
            }
          }}
        >
          <ZoomInIcon />
        </IconButton>
      </Tooltip>
      <Tooltip title="Zoom Out">
        <IconButton
          size="small"
          onClick={() => map.setZoom(map.getZoom() - 1)}
          sx={{
            color: '#00e5ff',
            '&:hover': {
              background: 'rgba(0,229,255,0.1)',
            }
          }}
        >
          <ZoomOutIcon />
        </IconButton>
      </Tooltip>
      <Tooltip title="Reset View">
        <IconButton
          size="small"
          onClick={() => map.setView([20, 0], 2)}
          sx={{
            color: '#ff1744',
            '&:hover': {
              background: 'rgba(255,23,68,0.1)',
            }
          }}
        >
          <CenterIcon />
        </IconButton>
      </Tooltip>
    </Box>
  );
}

// Component to handle map view changes (guarded to avoid re-render loops)
function ChangeView({ center, zoom }) {
  const map = useMap();
  const prevRef = useRef(null);
  const key = `${center[0]},${center[1]},${zoom}`;
  if (prevRef.current !== key) {
    prevRef.current = key;
    map.setView(center, zoom);
  }
  return null;
}

const AttackMap = () => {
  const theme = useTheme();
  const [points, setPoints] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [isDemoMode, setIsDemoMode] = useState(false);
  const [mapType, setMapType] = useState('world');
  const [pointSize, setPointSize] = useState(12);
  const [mapCenter, setMapCenter] = useState([20, 0]);
  const [mapZoom, setMapZoom] = useState(2);
  const [selectedPoint, setSelectedPoint] = useState(null);

  useEffect(() => {
    loadMapData();
    const interval = setInterval(loadMapData, 60000);
    return () => clearInterval(interval);
  }, []);

  const loadMapData = async () => {
    try {
      setError(null);
      const response = await api.get('/geo/attack-map');
      const data = response.data || [];
      setPoints(data);
      // Detect demo mode: backend returns demo data when no real traffic exists.
      // Demo data always has Beijing (39.9042, 116.4074) as the top point.
      const isDemo = data.length > 0 &&
        data[0].latitude === 39.9042 &&
        data[0].longitude === 116.4074 &&
        data[0].country === 'China';
      setIsDemoMode(isDemo);
    } catch (error) {
      console.error('Failed to load map data:', error);
      setError('Unable to connect to the backend. Make sure the NETCORE API is running.');
    } finally {
      setLoading(false);
    }
  };

  const handleMapTypeChange = (event) => {
    const type = event.target.value;
    setMapType(type);
    
    switch(type) {
      case 'world':
        setMapCenter([20, 0]);
        setMapZoom(2);
        break;
      case 'americas':
        setMapCenter([20, -80]);
        setMapZoom(3);
        break;
      case 'europe':
        setMapCenter([50, 10]);
        setMapZoom(4);
        break;
      case 'asia':
        setMapCenter([30, 100]);
        setMapZoom(3);
        break;
      default:
        break;
    }
  };

  const getMarkerColor = (count) => {
    if (count >= 20) return '#ff1744'; // Bright red
    if (count >= 10) return '#ff9100'; // Orange
    if (count >= 5) return '#ffc107';  // Yellow
    if (count >= 1) return '#00e5ff';  // Cyan
    return '#4caf50';                   // Green
  };

  const getMarkerGlow = (count) => {
    if (count >= 20) return '0 0 15px #ff1744';
    if (count >= 10) return '0 0 12px #ff9100';
    if (count >= 5) return '0 0 10px #ffc107';
    if (count >= 1) return '0 0 8px #00e5ff';
    return 'none';
  };

  const getMarkerSize = (count) => {
    return Math.min(pointSize + count * 0.5, 30);
  };

  if (loading && points.length === 0) {
    return (
      <Paper 
        sx={{ 
          p: 2, 
          display: 'flex', 
          justifyContent: 'center', 
          alignItems: 'center', 
          height: 600,
          background: 'linear-gradient(135deg, #0a0f0f 0%, #1a1f1f 100%)',
          border: '1px solid #2a2f2f',
        }}
      >
        <Box textAlign="center">
          <CircularProgress sx={{ color: '#00e5ff' }} />
          <Typography sx={{ mt: 2, color: '#666' }}>Loading attack map data...</Typography>
        </Box>
      </Paper>
    );
  }

  if (error) {
    return (
      <Paper 
        sx={{ 
          p: 3,
          background: 'linear-gradient(135deg, #0a0f0f 0%, #1a1f1f 100%)',
          border: '1px solid #ff1744',
        }}
      >
        <Box display="flex" alignItems="center" gap={1} mb={2}>
          <PublicIcon sx={{ color: '#ff1744' }} />
          <Typography variant="h6" sx={{ color: '#ff1744', fontWeight: 600 }}>
            LIVE ATTACK MAP
          </Typography>
        </Box>
        <Alert 
          severity="error" 
          sx={{ 
            background: 'rgba(255,23,68,0.1)', 
            border: '1px solid #ff1744',
            color: '#fff',
            '& .MuiAlert-icon': { color: '#ff1744' }
          }}
          action={
            <IconButton size="small" onClick={loadMapData} sx={{ color: '#00e5ff' }}>
              <RefreshIcon />
            </IconButton>
          }
        >
          {error}
        </Alert>
      </Paper>
    );
  }

  return (
    <Paper 
      sx={{ 
        p: 2, 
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
          background: 'linear-gradient(90deg, #ff1744, #ff9100, #00e5ff, #ff1744)',
          backgroundSize: '300% 100%',
          animation: 'gradient 3s ease infinite',
        },
        '@keyframes gradient': {
          '0%': { backgroundPosition: '0% 50%' },
          '50%': { backgroundPosition: '100% 50%' },
          '100%': { backgroundPosition: '0% 50%' },
        }
      }}
    >
      {/* Header */}
      <Box display="flex" justifyContent="space-between" alignItems="center" mb={2}>
        <Box display="flex" alignItems="center" gap={1}>
          <PublicIcon sx={{ color: '#00e5ff' }} />
          <Typography 
            variant="h6" 
            sx={{ 
              fontWeight: 600,
              letterSpacing: '0.5px',
              background: 'linear-gradient(135deg, #fff 0%, #00e5ff 100%)',
              WebkitBackgroundClip: 'text',
              WebkitTextFillColor: 'transparent',
            }}
          >
            LIVE ATTACK MAP
          </Typography>
          <Chip
            size="small"
            label={`${points.length} active sources`}
            sx={{
              background: '#1a1f1f',
              border: '1px solid #00e5ff',
              color: '#00e5ff',
              fontSize: '0.7rem',
              height: 20,
            }}
          />
          {isDemoMode && (
            <Tooltip title="No real network traffic detected. Showing representative global attack data for demonstration.">
              <Chip
                size="small"
                icon={<ScienceIcon sx={{ fontSize: '0.8rem !important', color: '#ffc107 !important' }} />}
                label="Demo Mode"
                sx={{
                  background: 'rgba(255,193,7,0.15)',
                  border: '1px solid #ffc107',
                  color: '#ffc107',
                  fontSize: '0.7rem',
                  height: 20,
                  cursor: 'help',
                }}
              />
            </Tooltip>
          )}
        </Box>
        <Box display="flex" gap={1}>
          <FormControl size="small" sx={{ minWidth: 100 }}>
            <Select 
              value={mapType} 
              onChange={handleMapTypeChange}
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
              <MenuItem value="world">🌍 World</MenuItem>
              <MenuItem value="americas">🌎 Americas</MenuItem>
              <MenuItem value="europe">🌍 Europe</MenuItem>
              <MenuItem value="asia">🌏 Asia</MenuItem>
            </Select>
          </FormControl>
          <IconButton 
            onClick={loadMapData} 
            size="small"
            sx={{
              color: '#00e5ff',
              border: '1px solid #2a2f2f',
              '&:hover': {
                background: 'rgba(0,229,255,0.1)',
                borderColor: '#00e5ff',
                boxShadow: '0 0 15px rgba(0,229,255,0.3)',
              }
            }}
          >
            <RefreshIcon />
          </IconButton>
        </Box>
      </Box>

      {/* Stats Summary Row - NEW */}
      <Box 
        sx={{ 
          display: 'flex', 
          gap: 2, 
          mb: 2,
          p: 1,
          background: 'rgba(0,0,0,0.3)',
          borderRadius: 1,
          border: '1px solid #2a2f2f',
        }}
      >
        <Tooltip title="Critical attacks (20+)">
          <Box display="flex" alignItems="center" gap={0.5}>
            <Box sx={{ width: 12, height: 12, borderRadius: '50%', bgcolor: '#ff1744', boxShadow: '0 0 10px #ff1744' }} />
            <Typography variant="caption" sx={{ color: '#ff1744', fontWeight: 'bold' }}>
              {points.filter(p => p.count >= 20).length} Critical
            </Typography>
          </Box>
        </Tooltip>
        <Tooltip title="High attacks (10-19)">
          <Box display="flex" alignItems="center" gap={0.5}>
            <Box sx={{ width: 12, height: 12, borderRadius: '50%', bgcolor: '#ff9100', boxShadow: '0 0 8px #ff9100' }} />
            <Typography variant="caption" sx={{ color: '#ff9100', fontWeight: 'bold' }}>
              {points.filter(p => p.count >= 10 && p.count < 20).length} High
            </Typography>
          </Box>
        </Tooltip>
        <Tooltip title="Medium attacks (5-9)">
          <Box display="flex" alignItems="center" gap={0.5}>
            <Box sx={{ width: 12, height: 12, borderRadius: '50%', bgcolor: '#ffc107', boxShadow: '0 0 6px #ffc107' }} />
            <Typography variant="caption" sx={{ color: '#ffc107', fontWeight: 'bold' }}>
              {points.filter(p => p.count >= 5 && p.count < 10).length} Medium
            </Typography>
          </Box>
        </Tooltip>
        <Tooltip title="Low attacks (1-4)">
          <Box display="flex" alignItems="center" gap={0.5}>
            <Box sx={{ width: 12, height: 12, borderRadius: '50%', bgcolor: '#00e5ff', boxShadow: '0 0 4px #00e5ff' }} />
            <Typography variant="caption" sx={{ color: '#00e5ff', fontWeight: 'bold' }}>
              {points.filter(p => p.count >= 1 && p.count < 5).length} Low
            </Typography>
          </Box>
        </Tooltip>
        <Box flex={1} />
        <Typography variant="caption" sx={{ color: '#4caf50' }}>
          ● Total Attacks: {points.reduce((sum, p) => sum + p.count, 0)}
        </Typography>
      </Box>

      {/* Map Container */}
      <Box 
        sx={{ 
          height: 450, 
          width: '100%', 
          borderRadius: 1, 
          overflow: 'hidden', 
          position: 'relative',
          border: '2px solid #2a2f2f',
          boxShadow: 'inset 0 0 30px rgba(0,0,0,0.5)',
        }}
      >
        <MapContainer
          center={mapCenter}
          zoom={mapZoom}
          style={{ height: '100%', width: '100%' }}
          zoomControl={false}
        >
          <ChangeView center={mapCenter} zoom={mapZoom} />
          <MapControls />
          
          {/* REAL MAP TILES - OpenStreetMap */}
          <TileLayer
            attribution='&copy; <a href="https://www.openstreetmap.org/copyright">OpenStreetMap</a>'
            url="https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png"
          />

          {/* Attack markers with enhanced visibility */}
          {points.map((point, index) => {
            if (!point.latitude || !point.longitude) return null;
            
            const size = getMarkerSize(point.count);
            const color = getMarkerColor(point.count);
            const glow = getMarkerGlow(point.count);
            
            return (
              <CircleMarker
                key={index}
                center={[point.latitude, point.longitude]}
                radius={size}
                pathOptions={{
                  fillColor: color,
                  color: '#ffffff',
                  weight: 3,
                  opacity: 1,
                  fillOpacity: 0.8,
                }}
                eventHandlers={{
                  mouseover: (e) => {
                    e.target.openPopup();
                    setSelectedPoint(point);
                  },
                  mouseout: (e) => {
                    e.target.closePopup();
                    setSelectedPoint(null);
                  },
                }}
              >
                <Popup 
                  className="custom-popup"
                  closeButton={false}
                >
                  <Box sx={{ minWidth: 250, p: 1 }}>
                    <Typography variant="subtitle2" sx={{ color: '#ff1744', fontWeight: 'bold', mb: 1 }}>
                      ⚡ ATTACK SOURCE
                    </Typography>
                    <Box sx={{ borderTop: '1px solid #333', my: 1 }} />
                    <Box display="flex" justifyContent="space-between" mb={1}>
                      <Typography variant="body2" color="text.secondary">Country:</Typography>
                      <Typography variant="body2" fontWeight="bold">{point.country || 'Unknown'}</Typography>
                    </Box>
                    {point.city && (
                      <Box display="flex" justifyContent="space-between" mb={1}>
                        <Typography variant="body2" color="text.secondary">City:</Typography>
                        <Typography variant="body2">{point.city}</Typography>
                      </Box>
                    )}
                    <Box display="flex" justifyContent="space-between" mb={1}>
                      <Typography variant="body2" color="text.secondary">Attacks:</Typography>
                      <Chip
                        label={point.count}
                        size="small"
                        sx={{
                          background: color,
                          color: 'white',
                          fontWeight: 'bold',
                          height: 20,
                          boxShadow: glow,
                        }}
                      />
                    </Box>
                    <Box display="flex" justifyContent="space-between">
                      <Typography variant="body2" color="text.secondary">Coordinates:</Typography>
                      <Typography variant="caption" sx={{ fontFamily: 'monospace' }}>
                        {point.latitude.toFixed(2)}, {point.longitude.toFixed(2)}
                      </Typography>
                    </Box>
                  </Box>
                </Popup>
              </CircleMarker>
            );
          })}
        </MapContainer>

        {/* Selected point info overlay */}
        {selectedPoint && (
          <Box
            sx={{
              position: 'absolute',
              bottom: 10,
              left: 10,
              background: 'rgba(10,15,15,0.95)',
              backdropFilter: 'blur(5px)',
              border: '2px solid #ff1744',
              borderRadius: 1,
              p: 1.5,
              zIndex: 1000,
              boxShadow: '0 0 20px #ff1744',
            }}
          >
            <Typography variant="caption" sx={{ color: '#fff', display: 'flex', alignItems: 'center', gap: 0.5 }}>
              <LocationIcon sx={{ color: '#ff1744', fontSize: 14 }} />
              <strong>{selectedPoint.country}</strong> • {selectedPoint.count} attacks
              {selectedPoint.city && <span> • {selectedPoint.city}</span>}
            </Typography>
          </Box>
        )}
      </Box>

      {/* Controls and Legend */}
      <Box display="flex" justifyContent="space-between" alignItems="center" mt={2} flexWrap="wrap" gap={2}>
        <Box display="flex" gap={2} alignItems="center">
          <Typography variant="caption" sx={{ color: '#888' }}>
            Marker Size:
          </Typography>
          <Slider
            size="small"
            value={pointSize}
            min={8}
            max={25}
            step={1}
            onChange={(e, val) => setPointSize(val)}
            sx={{
              width: 150,
              color: '#00e5ff',
              '& .MuiSlider-thumb': {
                background: '#00e5ff',
                boxShadow: '0 0 10px #00e5ff',
              },
            }}
          />
        </Box>
        
        <Box display="flex" gap={1} flexWrap="wrap">
          <Tooltip title="20+ attacks">
            <Chip
              size="small"
              label="Critical"
              sx={{
                background: '#ff1744',
                color: 'white',
                fontSize: '0.7rem',
                boxShadow: '0 0 10px #ff1744',
                border: '1px solid #fff',
              }}
            />
          </Tooltip>
          <Tooltip title="10-19 attacks">
            <Chip
              size="small"
              label="High"
              sx={{
                background: '#ff9100',
                color: 'white',
                fontSize: '0.7rem',
                boxShadow: '0 0 8px #ff9100',
                border: '1px solid #fff',
              }}
            />
          </Tooltip>
          <Tooltip title="5-9 attacks">
            <Chip
              size="small"
              label="Medium"
              sx={{
                background: '#ffc107',
                color: 'black',
                fontSize: '0.7rem',
                boxShadow: '0 0 6px #ffc107',
                border: '1px solid #fff',
              }}
            />
          </Tooltip>
          <Tooltip title="1-4 attacks">
            <Chip
              size="small"
              label="Low"
              sx={{
                background: '#00e5ff',
                color: 'black',
                fontSize: '0.7rem',
                boxShadow: '0 0 4px #00e5ff',
                border: '1px solid #fff',
              }}
            />
          </Tooltip>
        </Box>
        
        <Typography variant="caption" sx={{ color: '#4caf50', display: 'flex', alignItems: 'center', gap: 0.5 }}>
          <Box sx={{ width: 8, height: 8, borderRadius: '50%', bgcolor: '#4caf50', animation: 'pulse 2s infinite' }} />
          Live • {points.length} sources
        </Typography>
      </Box>

      {/* Animation styles */}
      <style>
        {`
          @keyframes pulse {
            0% { opacity: 0.5; transform: scale(1); }
            50% { opacity: 1; transform: scale(1.2); }
            100% { opacity: 0.5; transform: scale(1); }
          }
        `}
      </style>
    </Paper>
  );
};

export default AttackMap;