"""
Automated Incident Response System
"""
import os
import subprocess
import time
from datetime import datetime, timedelta
import json
import smtplib
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
import threading
import queue
from dotenv import load_dotenv

load_dotenv()

class IncidentResponse:
    def __init__(self, redis_client):
        self.redis = redis_client
        self.action_queue = queue.Queue()
        self.running = True
        self.incident_log = []
        
        # Configuration
        self.block_threshold = int(os.getenv('INCIDENT_BLOCK_THRESHOLD', '50'))
        self.auto_unblock_hours = int(os.getenv('AUTO_UNBLOCK_HOURS', '24'))
        self.max_actions_per_ip = int(os.getenv('MAX_ACTIONS_PER_IP', '5'))
        
        # Email settings
        self.email_enabled = os.getenv('EMAIL_ENABLED', 'false').lower() == 'true'
        self.smtp_server = os.getenv('SMTP_SERVER', 'smtp.gmail.com')
        self.smtp_port = int(os.getenv('SMTP_PORT', '587'))
        self.smtp_username = os.getenv('SMTP_USERNAME', '')
        self.smtp_password = os.getenv('SMTP_PASSWORD', '')
        self.from_email = os.getenv('FROM_EMAIL', '')
        self.to_emails = os.getenv('TO_EMAILS', '').split(',')
        
        # Start worker thread
        self.worker = threading.Thread(target=self._process_actions, daemon=True)
        self.worker.start()
        
        # Start unblock checker
        self.unblock_checker = threading.Thread(target=self._check_unblock, daemon=True)
        self.unblock_checker.start()
        
        print(f"🚨 Incident Response System initialized")
        print(f"   Block threshold: {self.block_threshold} alerts")
        print(f"   Auto-unblock after: {self.auto_unblock_hours}h")
    
    def trigger_response(self, alert):
        """Trigger automated response based on alert"""
        ip = alert.get('src_ip')
        threat_level = alert.get('threat_level', 'LOW')
        score = alert.get('anomaly_score', 0)
        
        # Skip private IPs
        if ip.startswith(('10.', '192.168.', '172.', '127.')):
            return None
        
        # Get IP's alert count
        alert_count = self.redis.increment_ip_alert_count(ip)
        
        actions = []
        
        # Determine actions based on threat level and count
        if threat_level == 'HIGH' or score > 0.9:
            actions.append('block')
            actions.append('email')
            
            if alert_count > self.block_threshold * 2:
                actions.append('log')
                actions.append('notify_admin')
        
        elif threat_level == 'MEDIUM' or score > 0.7:
            if alert_count > self.block_threshold:
                actions.append('block')
            actions.append('log')
        
        elif alert_count > self.block_threshold:
            actions.append('block')
        
        # Execute actions
        if actions:
            self.execute_actions(ip, actions, alert)
        
        return actions
    
    def execute_actions(self, ip, actions, alert):
        """Execute response actions"""
        incident = {
            'timestamp': datetime.now().isoformat(),
            'ip': ip,
            'actions': actions,
            'alert': alert,
            'status': 'pending'
        }
        
        print(f"\n🚨 Executing incident response for {ip}")
        print(f"   Actions: {', '.join(actions)}")
        
        for action in actions:
            try:
                if action == 'block':
                    self._block_ip(ip, alert)
                elif action == 'email':
                    self._send_alert_email(alert)
                elif action == 'log':
                    self._log_incident(incident)
                elif action == 'notify_admin':
                    self._notify_admin(incident)
                
                incident['status'] = 'completed'
                
            except Exception as e:
                print(f"❌ Failed to execute {action}: {e}")
                incident['status'] = 'failed'
                incident['error'] = str(e)
        
        # Store incident
        self.incident_log.append(incident)
        self.redis.binary_client.lpush('incidents', json.dumps(incident))
        self.redis.binary_client.ltrim('incidents', 0, 999)
    
    def _block_ip(self, ip, alert):
        """Block IP with firewall"""
        reason = f"Auto-blocked: {alert.get('threat_level')} threat, score {alert.get('anomaly_score', 0):.3f}"
        self.redis.add_to_blacklist(ip, reason)
        
        # Store block time for auto-unblock
        self.redis.client.setex(
            f"block_time:{ip}",
            timedelta(hours=self.auto_unblock_hours),
            datetime.now().isoformat()
        )
        
        print(f"🚫 Blocked IP {ip}")
    
    def _send_alert_email(self, alert):
        """Send email alert"""
        if not self.email_enabled:
            return
        
        try:
            msg = MIMEMultipart('alternative')
            msg['Subject'] = f"🚨 INCIDENT RESPONSE: {alert['threat_level']} - {alert['src_ip']}"
            msg['From'] = self.from_email
            msg['To'] = ', '.join(self.to_emails)
            
            html = f"""
            <html>
            <head>
                <style>
                    body {{ font-family: Arial, sans-serif; }}
                    .incident {{ padding: 20px; background-color: #ffebee; border-left: 5px solid #f44336; }}
                </style>
            </head>
            <body>
                <div class="incident">
                    <h2>🚨 Automated Incident Response Triggered</h2>
                    <p><strong>Time:</strong> {alert['timestamp']}</p>
                    <p><strong>Source IP:</strong> {alert['src_ip']}</p>
                    <p><strong>Threat Level:</strong> {alert['threat_level']}</p>
                    <p><strong>Score:</strong> {alert['anomaly_score']:.3f}</p>
                    <p><strong>Action Taken:</strong> IP Blocked</p>
                    <p><strong>Destination:</strong> {alert['dst_ip']}:{alert['dst_port']}</p>
                </div>
            </body>
            </html>
            """
            
            msg.attach(MIMEText(html, 'html'))
            
            with smtplib.SMTP(self.smtp_server, self.smtp_port) as server:
                server.starttls()
                server.login(self.smtp_username, self.smtp_password)
                server.send_message(msg)
            
            print(f"📧 Incident email sent")
            
        except Exception as e:
            print(f"❌ Failed to send email: {e}")
    
    def _log_incident(self, incident):
        """Log incident to file"""
        log_file = f"logs/incidents_{datetime.now().strftime('%Y%m')}.log"
        os.makedirs('logs', exist_ok=True)
        
        with open(log_file, 'a') as f:
            f.write(json.dumps(incident) + '\n')
    
    def _notify_admin(self, incident):
        """Notify admin via additional channel"""
        # Could be Slack, SMS, etc.
        print(f"📢 Admin notification required for {incident['ip']}")
    
    def _process_actions(self):
        """Background thread to process queued actions"""
        while self.running:
            try:
                action = self.action_queue.get(timeout=1)
                # Process queued actions if needed
            except queue.Empty:
                continue
    
    def _check_unblock(self):
        """Background thread to auto-unblock IPs after time period"""
        while self.running:
            try:
                # Get all blocked IPs
                blocked = self.redis.get_blacklisted_ips()
                
                for ip_info in blocked:
                    ip = ip_info['ip']
                    block_time = self.redis.client.get(f"block_time:{ip}")
                    
                    if block_time:
                        blocked_since = datetime.fromisoformat(block_time)
                        hours_blocked = (datetime.now() - blocked_since).total_seconds() / 3600
                        
                        if hours_blocked >= self.auto_unblock_hours:
                            print(f"🔄 Auto-unblocking {ip} after {hours_blocked:.1f} hours")
                            self.redis.remove_from_blacklist(ip)
                            
                            # Log unblock
                            unblock_event = {
                                'timestamp': datetime.now().isoformat(),
                                'ip': ip,
                                'reason': 'auto-unblock',
                                'hours_blocked': hours_blocked
                            }
                            self.redis.binary_client.lpush('unblock_events', json.dumps(unblock_event))
                
                time.sleep(3600)  # Check every hour
                
            except Exception as e:
                print(f"❌ Error in unblock checker: {e}")
                time.sleep(3600)
    
    def stop(self):
        """Stop the incident response system"""
        self.running = False
        self.worker.join(timeout=5)
        self.unblock_checker.join(timeout=5)
        print("🛑 Incident Response System stopped")
    
    def get_incident_summary(self):
        """Get summary of incidents"""
        return {
            'total_incidents': len(self.incident_log),
            'recent_incidents': self.incident_log[-10:],
            'blocked_ips': len(self.redis.get_blacklisted_ips()),
            'actions_by_type': self._count_actions()
        }
    
    def _count_actions(self):
        """Count actions by type"""
        counts = {'block': 0, 'email': 0, 'log': 0, 'notify_admin': 0}
        for incident in self.incident_log:
            for action in incident.get('actions', []):
                counts[action] = counts.get(action, 0) + 1
        return counts