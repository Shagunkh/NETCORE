# app/api/mitre_api.py
"""
MITRE ATT&CK API Endpoints for Dashboard
"""
from fastapi import APIRouter, HTTPException
from typing import Dict, List
from datetime import datetime, timedelta

router = APIRouter(prefix='/api/mitre', tags=['MITRE ATT&CK'])

# These will be initialized by main.py
mitre_mapper = None
kill_chain_tracker = None

def init_mitre_api(mapper, tracker):
    """Initialize MITRE API with mapper and tracker instances"""
    global mitre_mapper, kill_chain_tracker
    mitre_mapper = mapper
    kill_chain_tracker = tracker

@router.get('/matrix')
def get_mitre_matrix():
    """Get MITRE ATT&CK matrix with current threat counts"""
    if mitre_mapper is None:
        raise HTTPException(status_code=503, detail="MITRE mapper not initialized")
    return mitre_mapper.get_tactic_matrix()

@router.get('/techniques')
def get_technique_stats(limit: int = 20):
    """Get top MITRE techniques detected"""
    if mitre_mapper is None:
        raise HTTPException(status_code=503, detail="MITRE mapper not initialized")
    stats = mitre_mapper.get_technique_stats()
    # Return top N techniques
    if isinstance(stats, dict):
        items = list(stats.items())
        return dict(items[:limit])
    return stats

@router.get('/summary')
def get_attack_summary():
    """Get MITRE attack pattern summary"""
    if mitre_mapper is None:
        raise HTTPException(status_code=503, detail="MITRE mapper not initialized")
    return mitre_mapper.get_attack_pattern_summary()

@router.get('/campaigns')
def get_active_campaigns():
    """Get active attack campaigns"""
    if kill_chain_tracker is None:
        raise HTTPException(status_code=503, detail="Kill chain tracker not initialized")
    return kill_chain_tracker.get_active_campaigns()

@router.get('/track/{ip}')
def track_attacker(ip: str):
    """Track attacker progression through kill chain"""
    if kill_chain_tracker is None:
        raise HTTPException(status_code=503, detail="Kill chain tracker not initialized")
    return kill_chain_tracker.track_attacker(ip)

@router.get('/kill-chain/phases')
def get_kill_chain_phases():
    """Get all kill chain phases"""
    if kill_chain_tracker is None:
        raise HTTPException(status_code=503, detail="Kill chain tracker not initialized")
    return {
        "phases": kill_chain_tracker.KILL_CHAIN_PHASES,
        "total_phases": len(kill_chain_tracker.KILL_CHAIN_PHASES)
    }