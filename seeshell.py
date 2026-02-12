#!/usr/bin/env python3
"""
SeeSHELL - SSH Connection Manager for Blue Team Operations
Author: Caleb Drawhorn
Hosts a glossy yellow GNOME-themed web GUI for managing SSH connections,
keeping them alive, and logging all commands with a 90s OpenBSD aesthetic.

This tool is designed for legitimate sysadmin and security operations.
"""

import http.server
import socketserver
import json
import threading
import time
import os
import signal
import sys
import hashlib
import mimetypes
from datetime import datetime
from pathlib import Path
from collections import defaultdict
import queue

# Try to import WebSocket support
try:
    from websocket_server import WebsocketServer
    WEBSOCKET_AVAILABLE = True
except ImportError:
    WEBSOCKET_AVAILABLE = False
    print("[WARN] websocket-server library not found. Using fallback polling mechanism.")

# Try to import paramiko for SSH (optional - will work in simulation mode without it)
try:
    import paramiko
    PARAMIKO_AVAILABLE = True
except ImportError:
    PARAMIKO_AVAILABLE = False
    print("[WARN] paramiko not found. SeeSHELL will run in simulation mode.")

# Configuration
HOST = "127.0.0.1"
PORT = 8080
LOG_DIR = Path.home() / ".seeshell" / "logs"
SESSION_DIR = Path.home() / ".seeshell" / "sessions"
COMMAND_HISTORY_FILE = Path.home() / ".seeshell" / "command_history.log"

# Global state
connections = {}
command_logs = defaultdict(list)
keepalive_threads = {}
server = None

# Color codes for terminal output
COLORS = {
    'HEADER': '\033[95m',
    'OKBLUE': '\033[94m',
    'OKCYAN': '\033[96m',
    'OKGREEN': '\033[92m',
    'WARNING': '\033[93m',
    'FAIL': '\033[91m',
    'ENDC': '\033[0m',
    'BOLD': '\033[1m',
}


def log_message(message, level="INFO"):
    """Log a message with timestamp and level."""
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    color = COLORS.get(level, COLORS['ENDC'])
    print(f"{color}[{timestamp}] [{level}] {message}{COLORS['ENDC']}")


def ensure_directories():
    """Create necessary directories for SeeSHELL."""
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    SESSION_DIR.mkdir(parents=True, exist_ok=True)
    COMMAND_HISTORY_FILE.parent.mkdir(parents=True, exist_ok=True)
    log_message(f"Log directory: {LOG_DIR}")
    log_message(f"Session directory: {SESSION_DIR}")


def log_command(connection_id, command, output=None):
    """Log a command to the history file."""
    timestamp = datetime.now().isoformat()
    entry = {
        "timestamp": timestamp,
        "connection_id": connection_id,
        "command": command,
        "output": output
    }
    command_logs[connection_id].append(entry)
    
    # Write to persistent log file
    try:
        with open(COMMAND_HISTORY_FILE, 'a') as f:
            f.write(json.dumps(entry) + "\n")
        log_message(f"Logged command: {command} (ID: {connection_id})", "OKGREEN")
    except Exception as e:
        log_message(f"Failed to log command: {e}", "WARNING")


class SSHConnectionManager:
    """Manages SSH connections with keepalive functionality."""
    
    def __init__(self):
        self.connections = {}
        self.keepalive_tasks = {}
        
    def create_connection(self, host, port, username, password=None, key_file=None):
        """Create a new SSH connection."""
        conn_id = hashlib.md5(f"{host}:{port}:{username}".encode()).hexdigest()[:8]
        
        if PARAMIKO_AVAILABLE:
            try:
                client = paramiko.SSHClient()
                client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
                
                connect_kwargs = {
                    'hostname': host,
                    'port': int(port),
                    'username': username,
                    'timeout': 10,
                }
                
                if password:
                    connect_kwargs['password'] = password
                elif key_file:
                    connect_kwargs['key_filename'] = key_file
                else:
                    raise ValueError("Either password or key_file must be provided")
                
                client.connect(**connect_kwargs)
                self.connections[conn_id] = {
                    'client': client,
                    'host': host,
                    'port': port,
                    'username': username,
                    'connected': True,
                    'created_at': datetime.now().isoformat()
                }
                
                # Start keepalive thread
                self.start_keepalive(conn_id)
                log_message(f"SSH connection established: {conn_id} -> {host}:{port}", "OKGREEN")
                return conn_id, None
                
            except Exception as e:
                log_message(f"SSH connection failed: {e}", "FAIL")
                return None, str(e)
        else:
            # Simulation mode
            self.connections[conn_id] = {
                'client': None,
                'host': host,
                'port': port,
                'username': username,
                'connected': True,
                'created_at': datetime.now().isoformat(),
                'simulated': True
            }
            log_message(f"Simulated SSH connection: {conn_id} -> {host}:{port}", "OKCYAN")
            return conn_id, None
    
    def start_keepalive(self, conn_id):
        """Start a keepalive thread for a connection."""
        if conn_id in self.keepalive_tasks and self.keepalive_tasks[conn_id].is_alive():
            return
            
        def keepalive_loop():
            while conn_id in self.connections and self.connections[conn_id].get('connected'):
                try:
                    if self.connections[conn_id].get('client'):
                        # Send keepalive packet
                        transport = self.connections[conn_id]['client'].get_transport()
                        if transport:
                            transport.set_keepalive(30)
                    time.sleep(25)
                except Exception as e:
                    log_message(f"Keepalive failed for {conn_id}: {e}", "WARNING")
                    break
        
        thread = threading.Thread(target=keepalive_loop, daemon=True)
        thread.start()
        self.keepalive_tasks[conn_id] = thread
        log_message(f"Keepalive started for connection {conn_id}", "OKBLUE")
    
    def execute_command(self, conn_id, command):
        """Execute a command on a connection."""
        if conn_id not in self.connections:
            return None, "Connection not found"
        
        conn = self.connections[conn_id]
        if not conn.get('connected'):
            return None, "Connection not active"
        
        # Log the command
        log_command(conn_id, command)
        
        if conn.get('simulated') or not PARAMIKO_AVAILABLE:
            # Simulate command output
            simulated_output = self._simulate_command_output(command)
            return simulated_output, None
        else:
            try:
                stdin, stdout, stderr = conn['client'].exec_command(command)
                output = stdout.read().decode('utf-8', errors='replace')
                error = stderr.read().decode('utf-8', errors='replace')
                
                if error:
                    output += f"\n{error}"
                    
                log_message(f"Command executed on {conn_id}: {command[:50]}...", "OKBLUE")
                return output, None
                
            except Exception as e:
                log_message(f"Command execution failed: {e}", "FAIL")
                return None, str(e)
    
    def _simulate_command_output(self, command):
        """Generate simulated command output for demonstration."""
        cmd = command.strip().lower()
        
        if cmd == 'whoami':
            return self.connections[conn_id]['username'] if 'username' in dir() else 'user'
        elif cmd == 'hostname':
            return self.connections[conn_id]['host'] if 'host' in dir() else 'localhost'
        elif cmd == 'pwd':
            return '/home/' + (self.connections[conn_id]['username'] if 'username' in dir() else 'user')
        elif cmd == 'ls':
            return 'Documents  Downloads  Pictures  Music  Desktop  seeshell'
        elif cmd == 'uname -a':
            return 'OpenBSD 7.2-beta GENERIC#1000 amd64 amd64'

        return f"$ {command}\n[SeeSHELL] Command queued for execution on {self.connections[conn_id]['host']}"
    
    def disconnect(self, conn_id):
        """Disconnect a connection."""
        if conn_id in self.connections:
            if self.connections[conn_id].get('client'):
                self.connections[conn_id]['client'].close()
            self.connections[conn_id]['connected'] = False
            del self.connections[conn_id]
            log_message(f"Connection {conn_id} closed", "OKCYAN")
            return True
        return False
    
    def get_connections(self):
        """Get list of active connections."""
        return [
            {
                'id': conn_id,
                'host': conn['host'],
                'port': conn['port'],
                'username': conn['username'],
                'connected': conn.get('connected', False),
                'created_at': conn.get('created_at', 'Unknown')
            }
            for conn_id, conn in self.connections.items()
        ]
    
    def get_command_history(self, conn_id=None):
        """Get command history."""
        if conn_id and conn_id in command_logs:
            return command_logs[conn_id]
        return dict(command_logs)


# Global connection manager
conn_manager = SSHConnectionManager()


class SeeSHELLHTTPRequestHandler(http.server.SimpleHTTPRequestHandler):
    """Custom HTTP request handler for SeeSHELL."""
    
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=str(Path(__file__).parent), **kwargs)
    
    def do_GET(self):
        """Handle GET requests."""
        if self.path == '/':
            self.path = '/seeshell.html'
        elif self.path == '/api/connections':
            self.send_json_response(conn_manager.get_connections())
            return
        elif self.path == '/api/connections/history':
            self.send_json_response(conn_manager.get_command_history())
            return
        elif self.path == '/api/status':
            self.send_json_response({
                'status': 'running',
                'connections': len(conn_manager.connections),
                'version': '1.0.0',
                'author': 'Caleb Drawhorn'
            })
            return
        
        # Serve static files
        return super().do_GET()
    
    def do_POST(self):
        """Handle POST requests."""
        if self.path == '/api/connections/create':
            content_length = int(self.headers.get('Content-Length', 0))
            post_data = self.rfile.read(content_length)
            try:
                data = json.loads(post_data.decode('utf-8'))
                conn_id, error = conn_manager.create_connection(
                    host=data.get('host', 'localhost'),
                    port=data.get('port', 22),
                    username=data.get('username'),
                    password=data.get('password'),
                    key_file=data.get('key_file')
                )
                if conn_id:
                    self.send_json_response({'success': True, 'connection_id': conn_id})
                else:
                    self.send_json_response({'success': False, 'error': error}, status=400)
            except Exception as e:
                self.send_json_response({'success': False, 'error': str(e)}, status=400)
            return
        
        elif self.path == '/api/connections/execute':
            content_length = int(self.headers.get('Content-Length', 0))
            post_data = self.rfile.read(content_length)
            try:
                data = json.loads(post_data.decode('utf-8'))
                output, error = conn_manager.execute_command(
                    data.get('connection_id'),
                    data.get('command')
                )
                if output is not None:
                    self.send_json_response({'success': True, 'output': output})
                else:
                    self.send_json_response({'success': False, 'error': error}, status=400)
            except Exception as e:
                self.send_json_response({'success': False, 'error': str(e)}, status=400)
            return
        
        elif self.path == '/api/connections/disconnect':
            content_length = int(self.headers.get('Content-Length', 0))
            post_data = self.rfile.read(content_length)
            try:
                data = json.loads(post_data.decode('utf-8'))
                success = conn_manager.disconnect(data.get('connection_id'))
                self.send_json_response({'success': success})
            except Exception as e:
                self.send_json_response({'success': False, 'error': str(e)}, status=400)
            return
        
        self.send_json_response({'error': 'Not found'}, status=404)
    
    def send_json_response(self, data, status=200):
        """Send a JSON response."""
        response = json.dumps(data, indent=2).encode('utf-8')
        self.send_response(status)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', len(response))
        self.send_header('Access-Control-Allow-Origin', '*')
        self.end_headers()
        self.wfile.write(response)
    
    def log_message(self, format, *args):
        """Override to use our custom logger."""
        log_message(f"HTTP: {args[0]}", "OKCYAN")


class WebSocketHandler:
    """Handle WebSocket connections for real-time terminal communication."""
    
    def __init__(self):
        self.clients = {}
        self.server = None
    
    def new_client(self, client, server):
        """Called when a new client connects."""
        client_id = hashlib.md5(str(client['id']).encode()).hexdigest()[:8]
        self.clients[client_id] = {
            'client': client,
            'connection_id': None
        }
        log_message(f"WebSocket client connected: {client_id}", "OKGREEN")
    
    def client_left(self, client, server):
        """Called when a client disconnects."""
        for client_id, info in list(self.clients.items()):
            if info['client'] == client:
                del self.clients[client_id]
                log_message(f"WebSocket client disconnected: {client_id}", "WARNING")
                break
    
    def message_received(self, client, server, message):
        """Called when a message is received from a client."""
        try:
            data = json.loads(message)
            msg_type = data.get('type')
            
            if msg_type == 'execute':
                conn_id = data.get('connection_id')
                command = data.get('command')
                output, error = conn_manager.execute_command(conn_id, command)
                
                server.send_message(client, json.dumps({
                    'type': 'output',
                    'connection_id': conn_id,
                    'output': output,
                    'error': error
                }))
            
            elif msg_type == 'connect':
                conn_id, error = conn_manager.create_connection(
                    host=data.get('host'),
                    port=data.get('port', 22),
                    username=data.get('username'),
                    password=data.get('password')
                )
                server.send_message(client, json.dumps({
                    'type': 'connection_status',
                    'connection_id': conn_id,
                    'error': error
                }))
                
        except Exception as e:
            log_message(f"WebSocket message error: {e}", "FAIL")
            server.send_message(client, json.dumps({
                'type': 'error',
                'message': str(e)
            }))


def signal_handler(sig, frame):
    """Handle shutdown signals."""
    log_message("Shutting down SeeSHELL...", "WARNING")
    # Close all connections
    for conn_id in list(conn_manager.connections.keys()):
        conn_manager.disconnect(conn_id)
    if server:
        server.shutdown()
    sys.exit(0)


def main():
    """Main entry point for SeeSHELL."""
    global server
    
    print(COLORS['OKGREEN'] + r"""
    ╔═══════════════════════════════════════════════════════════╗
    ║                                                           ║
    ║     ████████╗███████╗██████╗ ███╗   ███╗██╗███╗   ██╗     ║
    ║     ╚══██╔══╝██╔════╝██╔══██╗████╗ ████║██║████╗  ██║     ║
    ║        ██║   █████╗  ██████╔╝██╔████╔██║██║██╔██╗ ██║     ║
    ║        ██║   ██╔══╝  ██╔══██╗██║╚██╔╝██║██║██║╚██╗██║     ║
    ║     ███████╗███████╗██║  ██║██║ ╚═╝ ██║██║██║ ╚████║     ║
    ║     ╚══════╝╚══════╝╚═╝  ╚═╝╚═╝     ╚═╝╚═╝╚═╝  ╚═══╝     ║
    ║                                                           ║
    ║        SSH Connection Manager - By Caleb Drawhorn         ║
    ║        Blue Team Security Operations Tool                 ║
    ║                                                           ║
    ╚═══════════════════════════════════════════════════════════╝
    """ + COLORS['ENDC'])
    
    print(f"{COLORS['OKCYAN']}Initializing SeeSHELL...{COLORS['ENDC']}")
    
    # Setup signal handlers
    signal.signal(signal.SIGINT, signal_handler)
    signal.signal(signal.SIGTERM, signal_handler)
    
    # Ensure directories exist
    ensure_directories()
    
    # Create HTTP server
    try:
        server = socketserver.TCPServer((HOST, PORT), SeeSHELLHTTPRequestHandler)
        server.allow_reuse_address = True
        print(f"{COLORS['OKGREEN']}SeeSHELL Server started successfully!{COLORS['ENDC']}")
        print(f"{COLORS['OKBLUE']}URL: http://{HOST}:{PORT}{COLORS['ENDC']}")
        print(f"{COLORS['WARNING']}Press Ctrl+C to stop{COLORS['ENDC']}")
        
        # Start WebSocket server if available
        if WEBSOCKET_AVAILABLE:
            ws_server = WebsocketServer(host=HOST, port=8080)
            ws_handler = WebSocketHandler()
            ws_server.set_fn_new_client(ws_handler.new_client)
            ws_server.set_fn_client_left(ws_handler.client_left)
            ws_server.set_fn_message_received(ws_handler.message_received)
            ws_thread = threading.Thread(target=ws_server.run_forever, daemon=True)
            ws_thread.start()
            print(f"{COLORS['OKCYAN']}WebSocket server started on port 8080{COLORS['ENDC']}")
        
        # Start HTTP server
        server.serve_forever()
        
    except OSError as e:
        if e.errno == 98:  # Address already in use
            print(f"{COLORS['FAIL']}Error: Port {PORT} is already in use{COLORS['ENDC']}")
            print(f"{COLORS['WARNING']}Try stopping other processes using port {PORT}{COLORS['ENDC']}")
        else:
            print(f"{COLORS['FAIL']}Failed to start server: {e}{COLORS['ENDC']}")
        sys.exit(1)
    except Exception as e:
        print(f"{COLORS['FAIL']}Server error: {e}{COLORS['ENDC']}")
        sys.exit(1)


if __name__ == "__main__":
    main()
