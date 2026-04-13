# app/micro_segmentation/__init__.py
"""
Micro-segmentation and network isolation
"""
from .segment_manager import SegmentManager
from .secure_channel import SecureChannel
from .quarantine import QuarantineManager

__all__ = ['SegmentManager', 'SecureChannel', 'QuarantineManager']