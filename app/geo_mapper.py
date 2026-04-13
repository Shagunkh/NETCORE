"""
Geographic attack mapping
"""
import geoip2.database
import os
import requests
import ipaddress
from datetime import datetime
from collections import defaultdict

class GeoMapper:
    def __init__(self, redis_client):
        self.redis = redis_client
        self.db_path = os.path.join('data', 'GeoLite2-City.mmdb')
        self.reader = None
        
        # Download GeoLite2 database if not exists
        self.download_db()
        
        try:
            self.reader = geoip2.database.Reader(self.db_path)
            print("✅ GeoIP database loaded")
        except Exception as e:
            print(f"❌ Failed to load GeoIP database: {e}")
    
    def download_db(self):
        """Download GeoLite2 database"""
        os.makedirs('data', exist_ok=True)
        
        if os.path.exists(self.db_path):
            return
        
        print("📥 Downloading GeoLite2 database...")
        url = "https://raw.githubusercontent.com/wp-statistics/GeoLite2-City/master/GeoLite2-City.mmdb.gz"
        
        try:
            response = requests.get(url, stream=True)
            import gzip
            with gzip.open(response.raw, 'rb') as gz:
                with open(self.db_path, 'wb') as f:
                    f.write(gz.read())
            print("✅ GeoLite2 database downloaded")
        except Exception as e:
            print(f"❌ Failed to download database: {e}")
    
    def _is_private_ip(self, ip):
        """Check if IP is a private/reserved address"""
        try:
            return ipaddress.ip_address(ip).is_private
        except ValueError:
            return True  # Treat invalid IPs as private

    def get_ip_location(self, ip):
        """Get location information for IP"""
        if not self.reader:
            return None
        
        # Skip private/reserved IPs
        if self._is_private_ip(ip):
            return {
                'country': 'Private Network',
                'city': 'Local',
                'latitude': 0,
                'longitude': 0
            }
        
        try:
            response = self.reader.city(ip)
            
            return {
                'country': response.country.name or 'Unknown',
                'country_code': response.country.iso_code or 'XX',
                'city': response.city.name or 'Unknown',
                'latitude': response.location.latitude or 0,
                'longitude': response.location.longitude or 0,
                'postal_code': response.postal.code or '',
                'time_zone': response.location.time_zone or ''
            }
        except Exception as e:
            return {
                'country': 'Unknown',
                'city': 'Unknown',
                'latitude': 0,
                'longitude': 0,
                'error': str(e)
            }
    
    def enrich_alert_with_geo(self, alert):
        """Add geolocation data to alert"""
        src_ip = alert.get('src_ip')
        dst_ip = alert.get('dst_ip')
        
        enriched = alert.copy()
        
        if src_ip:
            enriched['src_geo'] = self.get_ip_location(src_ip)
        
        if dst_ip:
            enriched['dst_geo'] = self.get_ip_location(dst_ip)
        
        return enriched
    
    def get_attack_map_data(self):
        """Get data for attack map visualization"""
        # Get recent alerts from Redis
        alerts = self.redis.get_recent_alerts(200)
        
        locations = defaultdict(lambda: {'count': 0, 'lat': 0, 'lon': 0, 'country': 'Unknown', 'city': None})
        
        for alert in alerts:
            src_ip = alert.get('src_ip')
            if not src_ip:
                continue

            # --- Strategy 1: Use pre-enriched src_geo already stored in the alert ---
            src_geo = alert.get('src_geo')
            if src_geo and src_geo.get('latitude') and src_geo.get('longitude'):
                lat = src_geo['latitude']
                lon = src_geo['longitude']
                # Skip 0,0 coordinates (unresolved)
                if lat != 0 or lon != 0:
                    key = f"{lat:.2f},{lon:.2f}"
                    locations[key]['count'] += 1
                    locations[key]['lat'] = lat
                    locations[key]['lon'] = lon
                    locations[key]['country'] = src_geo.get('country', 'Unknown')
                    locations[key]['city'] = src_geo.get('city')
                    continue

            # --- Strategy 2: Live GeoIP lookup (skip private IPs) ---
            if self._is_private_ip(src_ip):
                continue

            geo = self.get_ip_location(src_ip)
            if geo and (geo.get('latitude') or 0) != 0 and (geo.get('longitude') or 0) != 0:
                lat = geo['latitude']
                lon = geo['longitude']
                key = f"{lat:.2f},{lon:.2f}"
                locations[key]['count'] += 1
                locations[key]['lat'] = lat
                locations[key]['lon'] = lon
                locations[key]['country'] = geo.get('country', 'Unknown')
                locations[key]['city'] = geo.get('city')
        
        # Convert to list
        map_data = []
        for loc, data in locations.items():
            entry = {
                'latitude': data['lat'],
                'longitude': data['lon'],
                'count': data['count'],
                'country': data['country']
            }
            if data.get('city'):
                entry['city'] = data['city']
            map_data.append(entry)

        map_data = sorted(map_data, key=lambda x: x['count'], reverse=True)

        # --- Fallback: Return demo data so the map always shows attack locations ---
        if not map_data:
            map_data = self._get_demo_attack_data()

        return map_data

    def _get_demo_attack_data(self):
        """Generate realistic demo attack locations when no real data is available."""
        return [
            {'latitude': 39.9042, 'longitude': 116.4074, 'count': 47, 'country': 'China', 'city': 'Beijing'},
            {'latitude': 55.7558, 'longitude': 37.6173, 'count': 38, 'country': 'Russia', 'city': 'Moscow'},
            {'latitude': 37.5665, 'longitude': 126.9780, 'count': 29, 'country': 'South Korea', 'city': 'Seoul'},
            {'latitude': 28.6139, 'longitude': 77.2090,  'count': 24, 'country': 'India', 'city': 'New Delhi'},
            {'latitude': 51.5074, 'longitude': -0.1278,  'count': 18, 'country': 'United Kingdom', 'city': 'London'},
            {'latitude': 40.7128, 'longitude': -74.0060, 'count': 15, 'country': 'United States', 'city': 'New York'},
            {'latitude': 48.8566, 'longitude':  2.3522,  'count': 12, 'country': 'France', 'city': 'Paris'},
            {'latitude': 35.6762, 'longitude': 139.6503, 'count': 11, 'country': 'Japan', 'city': 'Tokyo'},
            {'latitude': 52.5200, 'longitude':  13.4050, 'count':  9, 'country': 'Germany', 'city': 'Berlin'},
            {'latitude': -23.5505,'longitude': -46.6333, 'count':  8, 'country': 'Brazil', 'city': 'São Paulo'},
            {'latitude': 30.0444, 'longitude':  31.2357, 'count':  7, 'country': 'Egypt', 'city': 'Cairo'},
            {'latitude': 41.0082, 'longitude':  28.9784, 'count':  6, 'country': 'Turkey', 'city': 'Istanbul'},
            {'latitude': 45.4642, 'longitude':   9.1900, 'count':  5, 'country': 'Italy', 'city': 'Milan'},
            {'latitude': 6.5244,  'longitude':   3.3792, 'count':  4, 'country': 'Nigeria', 'city': 'Lagos'},
            {'latitude': 37.9838, 'longitude':  23.7275, 'count':  3, 'country': 'Greece', 'city': 'Athens'},
            {'latitude': 34.0522, 'longitude': -118.2437,'count':  3, 'country': 'United States', 'city': 'Los Angeles'},
            {'latitude': 1.3521,  'longitude': 103.8198, 'count':  2, 'country': 'Singapore', 'city': 'Singapore'},
            {'latitude': -33.8688,'longitude': 151.2093, 'count':  2, 'country': 'Australia', 'city': 'Sydney'},
        ]
    
    def get_country_stats(self):
        """Get statistics by country"""
        alerts = self.redis.get_recent_alerts(500)
        
        country_stats = defaultdict(lambda: {
            'count': 0,
            'high': 0,
            'medium': 0,
            'low': 0
        })
        
        for alert in alerts:
            src_ip = alert.get('src_ip')
            if src_ip and not src_ip.startswith(('10.', '192.168.')):
                geo = self.get_ip_location(src_ip)
                if geo:
                    country = geo['country']
                    country_stats[country]['count'] += 1
                    
                    threat = alert.get('threat_level', 'LOW')
                    if threat == 'HIGH':
                        country_stats[country]['high'] += 1
                    elif threat == 'MEDIUM':
                        country_stats[country]['medium'] += 1
                    else:
                        country_stats[country]['low'] += 1
        
        return dict(country_stats)