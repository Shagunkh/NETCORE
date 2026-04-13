class WebSocketService {
  constructor() {
    this.socket = null;
    this.listeners = new Map();
  }

  connect() {
    this.socket = new WebSocket('ws://localhost:8000/ws');

    this.socket.onopen = () => {
      console.log('WebSocket connected');
      // Send ping every 30 seconds to keep connection alive
      this.pingInterval = setInterval(() => {
        if (this.socket && this.socket.readyState === WebSocket.OPEN) {
          this.socket.send('ping');
        }
      }, 30000);
    };

    this.socket.onmessage = (event) => {
      try {
        const data = JSON.parse(event.data);
        // Notify listeners
        if (this.listeners.has('alert')) {
          this.listeners.get('alert').forEach(callback => callback(data));
        }
      } catch (e) {
        // Not JSON - probably pong response
        console.log('Received:', event.data);
      }
    };

    this.socket.onclose = () => {
      console.log('WebSocket disconnected');
      if (this.pingInterval) {
        clearInterval(this.pingInterval);
      }
      // Attempt to reconnect after 5 seconds
      setTimeout(() => this.connect(), 5000);
    };
  }

  on(event, callback) {
    if (!this.listeners.has(event)) {
      this.listeners.set(event, []);
    }
    this.listeners.get(event).push(callback);
  }

  disconnect() {
    if (this.socket) {
      this.socket.close();
      this.socket = null;
    }
  }
}

// Create instance
const websocketService = new WebSocketService();

// Export the instance
export default websocketService;