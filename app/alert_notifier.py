import os
import smtplib
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from datetime import datetime
import threading
import queue
import time
from dotenv import load_dotenv

# Load environment variables
load_dotenv()

class AlertNotifier:
    def __init__(self):
        self.email_enabled = os.getenv('EMAIL_ENABLED', 'false').lower() == 'true'
        self.smtp_server = os.getenv('SMTP_SERVER', 'smtp.gmail.com')
        self.smtp_port = int(os.getenv('SMTP_PORT', '587'))
        self.smtp_username = os.getenv('SMTP_USERNAME', '')
        self.smtp_password = os.getenv('SMTP_PASSWORD', '')
        self.from_email = os.getenv('FROM_EMAIL', '')
        self.to_emails = os.getenv('TO_EMAILS', '').split(',')
        
        # Alert queue for async sending
        self.alert_queue = queue.Queue()
        self.running = True
        
        # Start background worker
        self.worker_thread = threading.Thread(target=self._worker, daemon=True)
        self.worker_thread.start()
        
        print(f"📧 Email notifier initialized (enabled: {self.email_enabled})")
    
    def send_alert(self, alert):
        """Queue alert for sending"""
        if not self.email_enabled:
            return
        self.alert_queue.put(alert)
    
    def _worker(self):
        """Background worker to send emails"""
        while self.running:
            try:
                alert = self.alert_queue.get(timeout=1)
                self._send_email(alert)
            except queue.Empty:
                continue
            except Exception as e:
                print(f"❌ Email worker error: {e}")
    
    def _send_email(self, alert):
        """Actually send the email"""
        try:
            # Create message
            msg = MIMEMultipart('alternative')
            msg['Subject'] = f"🚨 ALERT: {alert['threat_level']} - Suspicious Network Activity"
            msg['From'] = self.from_email
            msg['To'] = ', '.join(self.to_emails)
            
            # Create HTML content
            html = f"""
            <html>
            <head>
                <style>
                    body {{ font-family: Arial, sans-serif; }}
                    .alert {{ padding: 20px; border-radius: 5px; margin: 20px; }}
                    .HIGH {{ background-color: #ffebee; border-left: 5px solid #f44336; }}
                    .MEDIUM {{ background-color: #fff3e0; border-left: 5px solid #ff9800; }}
                    .LOW {{ background-color: #e8f5e9; border-left: 5px solid #4caf50; }}
                    .details {{ margin-top: 20px; }}
                    table {{ width: 100%; border-collapse: collapse; }}
                    td {{ padding: 10px; border: 1px solid #ddd; }}
                    .label {{ font-weight: bold; background-color: #f5f5f5; width: 30%; }}
                </style>
            </head>
            <body>
                <div class="alert {alert['threat_level']}">
                    <h2>🚨 Network Intrusion Alert</h2>
                    <p><strong>Time:</strong> {alert['timestamp']}</p>
                    <p><strong>Threat Level:</strong> <span style="color: {'red' if alert['threat_level'] == 'HIGH' else 'orange' if alert['threat_level'] == 'MEDIUM' else 'green'}">{alert['threat_level']}</span></p>
                    <p><strong>Anomaly Score:</strong> {alert['anomaly_score']:.3f}</p>
                    
                    <div class="details">
                        <h3>Flow Details</h3>
                        <table>
                            <tr><td class="label">Source IP</td><td>{alert['src_ip']}</td></tr>
                            <tr><td class="label">Source Port</td><td>{alert['src_port']}</td></tr>
                            <tr><td class="label">Destination IP</td><td>{alert['dst_ip']}</td></tr>
                            <tr><td class="label">Destination Port</td><td>{alert['dst_port']}</td></tr>
                            <tr><td class="label">Protocol</td><td>{'TCP' if alert['protocol'] == 6 else 'UDP' if alert['protocol'] == 17 else alert['protocol']}</td></tr>
                            <tr><td class="label">Packet Count</td><td>{alert['packet_count']}</td></tr>
                            <tr><td class="label">Flow Duration</td><td>{alert['flow_duration']:.2f}s</td></tr>
                        </table>
                    </div>
                    
                    <p><small>This is an automated alert from your Network IDS.</small></p>
                </div>
            </body>
            </html>
            """
            
            # Attach HTML content
            msg.attach(MIMEText(html, 'html'))
            
            # Send email
            with smtplib.SMTP(self.smtp_server, self.smtp_port) as server:
                server.starttls()
                server.login(self.smtp_username, self.smtp_password)
                server.send_message(msg)
            
            print(f"📧 Email alert sent for {alert['threat_level']} threat")
            
        except Exception as e:
            print(f"❌ Failed to send email: {e}")
    
    def stop(self):
        """Stop the notifier"""
        self.running = False
        self.worker_thread.join(timeout=5)