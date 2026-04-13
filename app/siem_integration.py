"""
SIEM Integration with Elasticsearch (Compatible with ES 9.x)
"""
from elasticsearch import Elasticsearch, helpers
from datetime import datetime, timedelta
import json
import os
from dotenv import load_dotenv

load_dotenv()

class SIEMIntegration:
    def __init__(self, redis_client):
        self.redis = redis_client
        self.es_enabled = os.getenv('ELASTICSEARCH_ENABLED', 'false').lower() == 'true'
        
        if self.es_enabled:
            self.es_host = os.getenv('ELSEARCH_HOST', 'localhost')
            self.es_port = int(os.getenv('ELSEARCH_PORT', '9200'))
            self.es_scheme = os.getenv('ELSEARCH_SCHEME', 'http')
            self.index_prefix = os.getenv('ELSEARCH_INDEX_PREFIX', 'nids-alerts')
            
            try:
                # Build connection URL
                es_url = f"{self.es_scheme}://{self.es_host}:{self.es_port}"
                
                # For ES 9.x, use the new client syntax
                self.es = Elasticsearch(
                    es_url,
                    request_timeout=30,  # Note: 'timeout' is now 'request_timeout'
                    max_retries=3,
                    retry_on_timeout=True
                )
                
                # Test connection
                if self.es.ping():
                    print(f"✅ Connected to Elasticsearch at {es_url}")
                    self.setup_index_template()
                else:
                    print("❌ Could not ping Elasticsearch")
                    self.es_enabled = False
                    
            except Exception as e:
                print(f"❌ Elasticsearch connection error: {e}")
                self.es_enabled = False
        else:
            print("⚠️ Elasticsearch integration disabled")
    
    def setup_index_template(self):
        """Create index template for NIDS alerts"""
        template = {
            "index_patterns": [f"{self.index_prefix}-*"],
            "template": {
                "settings": {
                    "number_of_shards": 1,
                    "number_of_replicas": 0,
                    "refresh_interval": "5s"
                },
                "mappings": {
                    "properties": {
                        "@timestamp": {"type": "date"},
                        "timestamp": {"type": "date"},
                        "threat_level": {"type": "keyword"},
                        "anomaly_score": {"type": "float"},
                        "ensemble_score": {"type": "float"},
                        "dl_score": {"type": "float"},
                        "src_ip": {"type": "ip"},
                        "dst_ip": {"type": "ip"},
                        "src_port": {"type": "integer"},
                        "dst_port": {"type": "integer"},
                        "protocol": {"type": "integer"},
                        "packet_count": {"type": "integer"},
                        "flow_duration": {"type": "float"},
                        "model_agreement": {"type": "float"},
                        "cached": {"type": "boolean"},
                        "incident_actions": {"type": "keyword"},
                        
                        # Geo fields
                        "src_geo": {
                            "properties": {
                                "country": {"type": "keyword"},
                                "city": {"type": "keyword"},
                                "latitude": {"type": "float"},
                                "longitude": {"type": "float"}
                            }
                        },
                        "dst_geo": {
                            "properties": {
                                "country": {"type": "keyword"},
                                "city": {"type": "keyword"},
                                "latitude": {"type": "float"},
                                "longitude": {"type": "float"}
                            }
                        },
                        
                        # Threat intel fields
                        "src_intel": {
                            "properties": {
                                "malicious": {"type": "integer"},
                                "suspicious": {"type": "integer"},
                                "harmless": {"type": "integer"},
                                "country": {"type": "keyword"},
                                "as_owner": {"type": "keyword"}
                            }
                        }
                    }
                }
            }
        }
        
        try:
            # For ES 9.x, use index_template APIs
            if not self.es.indices.exists_index_template(name=f"{self.index_prefix}-template"):
                self.es.indices.put_index_template(
                    name=f"{self.index_prefix}-template",
                    body=template
                )
                print(f"✅ Created Elasticsearch index template: {self.index_prefix}-template")
            else:
                print(f"📂 Elasticsearch index template already exists")
        except Exception as e:
            print(f"❌ Failed to create template: {e}")
    
    def send_alert(self, alert):
        """Send alert to Elasticsearch"""
        if not self.es_enabled:
            return False
        
        try:
            # Add @timestamp for Kibana compatibility
            alert['@timestamp'] = alert.get('timestamp', datetime.now().isoformat())
            
            # Create index name with date pattern
            today = datetime.now().strftime('%Y.%m.%d')
            index_name = f"{self.index_prefix}-{today}"
            
            # Send to Elasticsearch
            response = self.es.index(
                index=index_name,
                document=alert  # Note: 'body' is now 'document' in ES 9.x
            )
            
            print(f"📤 Alert sent to Elasticsearch: {response['result']} (index: {index_name})")
            return True
            
        except Exception as e:
            print(f"❌ Failed to send to Elasticsearch: {e}")
            return False
    
    def bulk_send_alerts(self, alerts):
        """Send multiple alerts in bulk"""
        if not self.es_enabled or not alerts:
            return 0
        
        actions = []
        today = datetime.now().strftime('%Y.%m.%d')
        index_name = f"{self.index_prefix}-{today}"
        
        for alert in alerts:
            alert['@timestamp'] = alert.get('timestamp', datetime.now().isoformat())
            actions.append({
                "_index": index_name,
                "_source": alert
            })
        
        try:
            success, failed = helpers.bulk(self.es, actions, stats_only=True, raise_on_error=False)
            print(f"📤 Bulk sent: {success} succeeded, {failed} failed to {index_name}")
            return success
        except Exception as e:
            print(f"❌ Bulk send failed: {e}")
            return 0
    
    def search_alerts(self, query=None, time_range='24h', size=100):
        """Search alerts in Elasticsearch"""
        if not self.es_enabled:
            return []
        
        # Build time range
        now = datetime.now()
        if time_range == '24h':
            gte = now - timedelta(hours=24)
        elif time_range == '7d':
            gte = now - timedelta(days=7)
        elif time_range == '30d':
            gte = now - timedelta(days=30)
        else:
            gte = now - timedelta(hours=24)
        
        # Build search query
        search_body = {
            "query": {
                "bool": {
                    "must": [
                        {"range": {"@timestamp": {"gte": gte.isoformat()}}}
                    ]
                }
            },
            "sort": [{"@timestamp": {"order": "desc"}}],
            "size": size
        }
        
        # Add custom query if provided
        if query:
            search_body["query"]["bool"]["must"].append(
                {"query_string": {"query": query}}
            )
        
        try:
            response = self.es.search(
                index=f"{self.index_prefix}-*",
                body=search_body
            )
            
            hits = response['hits']['hits']
            return [hit['_source'] for hit in hits]
            
        except Exception as e:
            print(f"❌ Search failed: {e}")
            return []
    
    def get_statistics(self):
        """Get statistics from Elasticsearch"""
        if not self.es_enabled:
            return {}
        
        try:
            # Get total alerts
            total = self.es.count(index=f"{self.index_prefix}-*")['count']
            
            # Get alerts by threat level
            threat_levels = {}
            for level in ['HIGH', 'MEDIUM', 'LOW']:
                query = {
                    "query": {
                        "term": {"threat_level": level}
                    }
                }
                count = self.es.count(index=f"{self.index_prefix}-*", body=query)['count']
                threat_levels[level] = count
            
            # Get top source IPs
            top_ips = self.es.search(
                index=f"{self.index_prefix}-*",
                body={
                    "size": 0,
                    "aggs": {
                        "top_src_ips": {
                            "terms": {"field": "src_ip", "size": 10}
                        }
                    }
                }
            )
            
            # Get daily trend
            daily_trend = self.es.search(
                index=f"{self.index_prefix}-*",
                body={
                    "size": 0,
                    "aggs": {
                        "alerts_over_time": {
                            "date_histogram": {
                                "field": "@timestamp",
                                "calendar_interval": "hour"
                            }
                        }
                    }
                }
            )
            
            return {
                'total_alerts': total,
                'threat_levels': threat_levels,
                'top_ips': [
                    {'ip': bucket['key'], 'count': bucket['doc_count']}
                    for bucket in top_ips['aggregations']['top_src_ips']['buckets']
                ],
                'hourly_trend': [
                    {'time': bucket['key_as_string'], 'count': bucket['doc_count']}
                    for bucket in daily_trend['aggregations']['alerts_over_time']['buckets']
                ]
            }
            
        except Exception as e:
            print(f"❌ Failed to get statistics: {e}")
            return {}
    
    def delete_old_indices(self, days_to_keep=30):
        """Delete indices older than specified days"""
        if not self.es_enabled:
            return
        
        try:
            cutoff = datetime.now() - timedelta(days=days_to_keep)
            indices = self.es.indices.get(index=f"{self.index_prefix}-*")
            
            for index_name in indices:
                # Extract date from index name (assuming format: prefix-YYYY.MM.DD)
                try:
                    date_str = index_name.replace(f"{self.index_prefix}-", "")
                    index_date = datetime.strptime(date_str, '%Y.%m.%d')
                    
                    if index_date < cutoff:
                        self.es.indices.delete(index=index_name)
                        print(f"🗑️ Deleted old index: {index_name}")
                except:
                    continue
                    
        except Exception as e:
            print(f"❌ Failed to delete old indices: {e}")