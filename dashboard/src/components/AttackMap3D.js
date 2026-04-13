import React, { useState, useEffect, useRef, useMemo } from 'react';
import { Paper, Typography, Box, Chip, IconButton, Tooltip, FormControl, Select, MenuItem, CircularProgress } from '@mui/material';
import { Public as PublicIcon, Refresh as RefreshIcon, LocationOn as LocationIcon } from '@mui/icons-material';
import { Canvas, useFrame } from '@react-three/fiber';
import { OrbitControls, Sphere, Html, Line } from '@react-three/drei';
import * as THREE from 'three';
import api from '../services/api';

// Utility to convert lat/long to 3D coordinates on a sphere
const latLongToVector3 = (lat, lon, radius) => {
  const phi = (90 - lat) * (Math.PI / 180);
  const theta = (lon + 180) * (Math.PI / 180);

  const x = -(radius * Math.sin(phi) * Math.cos(theta));
  const z = (radius * Math.sin(phi) * Math.sin(theta));
  const y = (radius * Math.cos(phi));

  return new THREE.Vector3(x, y, z);
};

// Component for a glowing node
const AttackNode = ({ lat, lon, count, radius, country, city, color, onClick }) => {
  const position = latLongToVector3(lat, lon, radius);
  const size = Math.min(0.005 + count * 0.0005, 0.05);

  return (
    <mesh position={position} onClick={onClick}>
      <sphereGeometry args={[size, 16, 16]} />
      <meshBasicMaterial color={color} />
      {/* Glow halo */}
      <mesh>
        <sphereGeometry args={[size * 1.5, 16, 16]} />
        <meshBasicMaterial color={color} transparent opacity={0.3} />
      </mesh>
    </mesh>
  );
};

// Component for an animated arc
const AttackArc = ({ startLat, startLon, endLat, endLon, color, radius }) => {
  const start = latLongToVector3(startLat, startLon, radius);
  const end = latLongToVector3(endLat, endLon, radius);
  
  // Calculate mid point for the arc
  const mid = start.clone().lerp(end, 0.5);
  const distance = start.distanceTo(end);
  mid.normalize().multiplyScalar(radius + distance * 0.4); // Arc height depends on distance

  const curve = useMemo(() => new THREE.QuadraticBezierCurve3(start, mid, end), [start, mid, end]);
  const points = useMemo(() => curve.getPoints(50), [curve]);

  const lineRef = useRef();

  useFrame((state) => {
    if (lineRef.current && lineRef.current.material) {
      // Simple pulse effect by shifting dash offset
      lineRef.current.material.dashOffset -= 0.02;
    }
  });

  return (
    <Line
      ref={lineRef}
      points={points}
      color={color}
      lineWidth={1.5}
      dashed={true}
      dashScale={50}
      dashSize={2}
      dashOffset={0}
      transparent
      opacity={0.6}
    />
  );
};

const GlobeScene = ({ points, target, setTarget }) => {
  const groupRef = useRef();

  // Rotate globe slowly
  useFrame(() => {
    if (groupRef.current) {
      groupRef.current.rotation.y += 0.001;
    }
  });

  const GLOBE_RADIUS = 2;
  
  // Load a sleek dark earth texture for geographical context
  const textureLoader = new THREE.TextureLoader();
  const earthTexture = useMemo(() => {
    // using a reliable neutral dark-mode earth map for continents
    return textureLoader.load('https://unpkg.com/three-globe/example/img/earth-dark.jpg');
  }, []);

  // Let's assume a central SOC target point (e.g. Washington DC)
  const socLat = 38.9072;
  const socLon = -77.0369;

  const getMarkerColor = (count) => {
    if (count >= 20) return '#ff1744'; // Bright red
    if (count >= 10) return '#ff9100'; // Orange
    if (count >= 5) return '#ffc107';  // Yellow
    if (count >= 1) return '#00e5ff';  // Cyan
    return '#4caf50';                   // Green
  };

  return (
    <group ref={groupRef}>
      {/* Atmosphere Glow */}
      <Sphere args={[GLOBE_RADIUS * 1.05, 32, 32]}>
        <meshPhongMaterial 
          color="#00e5ff"
          transparent={true}
          opacity={0.05}
          side={THREE.BackSide}
          blending={THREE.AdditiveBlending}
        />
      </Sphere>

      {/* The Globe Wireframe */}
      <Sphere args={[GLOBE_RADIUS, 64, 64]}>
        <meshPhongMaterial 
          color="#00e5ff" 
          emissive="#002244"
          wireframe={true}
          transparent={true}
          opacity={0.15}
        />
      </Sphere>
      
      {/* Solid inner globe with continent map texture */}
      <Sphere args={[GLOBE_RADIUS * 0.99, 64, 64]}>
        <meshBasicMaterial 
           map={earthTexture}
           color="#ffffff" 
        />
      </Sphere>

      {/* Target SOC Node */}
      <AttackNode 
        lat={socLat} lon={socLon} count={50} radius={GLOBE_RADIUS} 
        color="#00ff00" 
        onClick={(e) => { e.stopPropagation(); setTarget({ country: 'SOC Data Center', count: '-', city: 'Washington DC' }); }} 
      />

      {/* Attack Sources & Arcs */}
      {points.map((p, idx) => {
        if (!p.latitude || !p.longitude) return null;
        const color = getMarkerColor(p.count);
        return (
          <React.Fragment key={idx}>
            <AttackNode 
              lat={p.latitude} 
              lon={p.longitude} 
              count={p.count} 
              radius={GLOBE_RADIUS} 
              color={color}
              onClick={(e) => { e.stopPropagation(); setTarget(p); }}
            />
            <AttackArc 
              startLat={p.latitude} startLon={p.longitude}
              endLat={socLat} endLon={socLon}
              color={color} radius={GLOBE_RADIUS}
            />
          </React.Fragment>
        );
      })}
    </group>
  );
};

const AttackMap3D = () => {
  const [points, setPoints] = useState([]);
  const [loading, setLoading] = useState(true);
  const [selectedPoint, setSelectedPoint] = useState(null);

  useEffect(() => {
    loadMapData();
    const interval = setInterval(loadMapData, 60000);
    return () => clearInterval(interval);
  }, []);

  const loadMapData = async () => {
    try {
      const response = await api.get('/geo/attack-map');
      let livePoints = response.data || [];
      setPoints(livePoints);
    } catch (error) {
      console.error('Failed to load map data:', error);
    } finally {
      setLoading(false);
    }
  };

  if (loading && points.length === 0) {
    return (
      <Paper sx={{ p: 2, display: 'flex', justifyContent: 'center', alignItems: 'center', height: 600, background: '#0a0f0f', border: '1px solid #2a2f2f' }}>
        <Box textAlign="center">
          <CircularProgress sx={{ color: '#00e5ff' }} />
          <Typography sx={{ mt: 2, color: '#666' }}>Initializing 3D spatial array...</Typography>
        </Box>
      </Paper>
    );
  }

  return (
    <Paper 
      sx={{ 
        p: 0, 
        background: 'radial-gradient(circle at center, #0a0f0f 0%, #000000 100%)',
        border: '1px solid rgba(0, 229, 255, 0.1)',
        boxShadow: '0 8px 32px rgba(0,0,0,0.6)',
        position: 'relative',
        height: 650,
        overflow: 'hidden'
      }}
    >
      {/* Header Overlay */}
      <Box sx={{ position: 'absolute', top: 20, left: 20, right: 20, zIndex: 10, display: 'flex', justifyContent: 'space-between', pointerEvents: 'none' }}>
        <Box display="flex" alignItems="center" gap={1}>
          <PublicIcon sx={{ color: '#00e5ff' }} />
          <Typography variant="h6" sx={{ fontWeight: 800, color: '#fff', textShadow: '0 0 10px rgba(0,229,255,0.5)' }}>
            3D SPATIAL THREAT BATTLE MAP
          </Typography>
          <Chip
            size="small"
            label={`${points.length} ACTIVE VECTORS`}
            sx={{ background: 'rgba(255, 23, 68, 0.1)', border: '1px solid #ff1744', color: '#ff1744', fontWeight: 800, fontSize: '0.65rem' }}
          />
        </Box>
        <Box sx={{ pointerEvents: 'auto' }}>
          <IconButton onClick={loadMapData} size="small" sx={{ color: '#00e5ff', bgcolor: 'rgba(0,229,255,0.1)' }}>
            <RefreshIcon />
          </IconButton>
        </Box>
      </Box>

      {/* 3D Canvas */}
      <Canvas camera={{ position: [0, 0, 6], fov: 45 }}>
        <ambientLight intensity={1.5} />
        <directionalLight position={[10, 10, 5]} intensity={2} color="#00e5ff" />
        <directionalLight position={[-10, -10, -5]} intensity={1} color="#ff1744" />
        <OrbitControls enablePan={false} enableZoom={true} autoRotate={false} />
        <GlobeScene points={points} target={selectedPoint} setTarget={setSelectedPoint} />
      </Canvas>

      {/* Selected Point Info Overlay */}
      {selectedPoint && (
        <Box
          sx={{
            position: 'absolute',
            bottom: 20,
            left: 20,
            background: 'rgba(10,15,15,0.8)',
            backdropFilter: 'blur(10px)',
            border: '1px solid #00e5ff',
            borderLeft: '4px solid #ff1744',
            borderRadius: 1,
            p: 2,
            zIndex: 10,
            boxShadow: '0 0 20px rgba(0,229,255,0.1)',
            minWidth: 200
          }}
        >
          <Typography variant="caption" sx={{ color: '#00e5ff', fontWeight: 800 }}>SOURCE TELEMETRY</Typography>
          <Box display="flex" alignItems="center" gap={1} mt={1}>
            <LocationIcon sx={{ color: '#ff1744', fontSize: 16 }} />
            <Typography variant="subtitle2" sx={{ fontWeight: 800 }}>
              {selectedPoint.country} {selectedPoint.city && `(${selectedPoint.city})`}
            </Typography>
          </Box>
          <Typography variant="h5" sx={{ mt: 1, fontWeight: 900, color: '#fff' }}>
            {selectedPoint.count} <Typography component="span" variant="caption" sx={{ color: 'rgba(255,255,255,0.5)' }}>ATTACKS/SEC</Typography>
          </Typography>
        </Box>
      )}

      {/* Instructions / Legend Overlay */}
      <Box sx={{ position: 'absolute', bottom: 20, right: 20, pointerEvents: 'none', textAlign: 'right' }}>
        <Typography variant="caption" sx={{ color: 'rgba(255,255,255,0.3)', display: 'block', mb: 1 }}>
          DRAG TO ROTATE • SCROLL TO ZOOM
        </Typography>
        <Box display="flex" gap={1} justifyContent="flex-end">
          <Chip size="small" label="CRITICAL" sx={{ height: 16, fontSize: '0.55rem', bgcolor: 'rgba(255, 23, 68, 0.2)', color: '#ff1744' }} />
          <Chip size="small" label="HIGH" sx={{ height: 16, fontSize: '0.55rem', bgcolor: 'rgba(255, 145, 0, 0.2)', color: '#ff9100' }} />
        </Box>
      </Box>
    </Paper>
  );
};

export default AttackMap3D;
