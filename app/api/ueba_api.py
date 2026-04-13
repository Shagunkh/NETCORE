# app/api/ueba_api.py
"""
UEBA (User & Entity Behavior Analytics) API Endpoints
"""
import json
from fastapi import APIRouter, HTTPException, Query
from typing import List, Dict, Optional
from datetime import datetime, timedelta

router = APIRouter(prefix='/api/ueba', tags=['UEBA'])

# These will be initialized by main.py
ueba_engine = None

def init_ueba_api(engine):
    """Initialize UEBA API with engine instance"""
    global ueba_engine
    ueba_engine = engine

@router.get('/users/risk')
def get_high_risk_users(limit: int = Query(20, ge=1, le=100)):
    """Get users with highest risk scores"""
    if ueba_engine is None:
        raise HTTPException(status_code=503, detail="UEBA engine not initialized")
    return ueba_engine.get_high_risk_users(limit)

@router.get('/user/{user_id}/risk')
def get_user_risk_profile(user_id: str):
    """Get risk profile for a specific user"""
    if ueba_engine is None:
        raise HTTPException(status_code=503, detail="UEBA engine not initialized")
    return ueba_engine.get_user_risk_profile(user_id)

@router.get('/user/{user_id}/baseline')
def get_user_baseline(user_id: str):
    """Get behavioral baseline for a user"""
    if ueba_engine is None:
        raise HTTPException(status_code=503, detail="UEBA engine not initialized")
    baseline = ueba_engine.user_baseline.get_baseline(user_id)
    if not baseline:
        raise HTTPException(status_code=404, detail=f"No baseline found for user {user_id}")
    return baseline

@router.post('/user/{user_id}/baseline/build')
def build_user_baseline(user_id: str):
    """Build or rebuild baseline for a user"""
    if ueba_engine is None:
        raise HTTPException(status_code=503, detail="UEBA engine not initialized")
    baseline = ueba_engine.user_baseline.build_baseline(user_id)
    return {'status': 'success', 'baseline': baseline}

@router.get('/alerts')
def get_ueba_alerts(limit: int = Query(50, ge=1, le=200)):
    """Get recent UEBA alerts"""
    if ueba_engine is None:
        raise HTTPException(status_code=503, detail="UEBA engine not initialized")
    
    try:
        # Try to get from both possible Redis lists
        alerts = ueba_engine.redis.client.lrange('ueba_alerts', 0, limit - 1)
        if not alerts:
            alerts = ueba_engine.redis.client.lrange('ueba_global_alerts', 0, limit - 1)
        
        result = []
        for alert in alerts:
            try:
                result.append(json.loads(alert))
            except Exception as e:
                print(f"Error parsing alert: {e}")
                continue
        return result
    except Exception as e:
        print(f"Error getting UEBA alerts: {e}")
        return []

@router.get('/statistics')
def get_ueba_statistics():
    """Get UEBA system statistics"""
    if ueba_engine is None:
        raise HTTPException(status_code=503, detail="UEBA engine not initialized")
    return ueba_engine.get_ueba_statistics()

@router.get('/peer-group/{user_id}')
def get_peer_group_status(user_id: str):
    """Get user's peer group comparison"""
    if ueba_engine is None:
        raise HTTPException(status_code=503, detail="UEBA engine not initialized")
    return ueba_engine.peer_group.get_user_peer_status(user_id)

@router.post('/analyze')
def analyze_user_activity(user_id: str, activity: Dict):
    """Analyze a single user activity"""
    if ueba_engine is None:
        raise HTTPException(status_code=503, detail="UEBA engine not initialized")
    return ueba_engine.analyze_user_activity(user_id, activity)

@router.post('/batch-analyze')
def batch_analyze(hours: int = Query(24, ge=1, le=168)):
    """Batch analyze activities in time window"""
    if ueba_engine is None:
        raise HTTPException(status_code=503, detail="UEBA engine not initialized")
    results = ueba_engine.batch_analyze(hours)
    return {
        'total_analyzed': len(results),
        'results': results[:50]  # Return top 50
    }