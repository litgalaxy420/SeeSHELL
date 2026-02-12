#!/usr/bin/env python3
"""
SeeSHELL - SSH Connection Manager & Listener for Blue Team Operations
Author: Caleb Drawhorn
Hosts a glossy yellow GNOME-themed web GUI for managing SSH connections,
keeping them alive, and logging all commands with a 90s OpenBSD aesthetic.

This tool can act as an SSH LISTENER - accepting incoming SSH connections
from users who SSH into your IP, managing those connections, and logging
all activity.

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
import socket
import select
from datetime import datetime
from pathlib import Path
from collections import defaultdict
import queue

# Try to import paramiko for SSH server functionality
try:
    import paramiko
    PARAMIKO_AVAILABLE = True
except ImportError:
    PARAMIKO_AVAILABLE = False
    print("[WARN] paramiko not found. SSH listener mode requires paramiko.")

# Configuration
WEB_HOST = "0.0.0.0"  # Listen on all interfaces for web GUI
WEB_PORT = 8080
SSH_HOST = "0.0.0.0"  # Listen on all interfaces for SSH
SSH_PORT = 2222  # SSH listener port (standard is 22, but we use 2222 to avoid requiring root)
LOG_DIR = Path.home() / ".seeshell" / "logs"
SESSION_DIR = Path.home() / ".seeshell" / "sessions"
COMMAND_HISTORY_FILE = Path.home() / ".seeshell" / "command_history.log"
SSH_KEY_FILE = Path.home() / ".seeshell" / "ssh_host_key"

# Global state
incoming_connections = {}  # Store incoming SSH connections
command_logs = defaultdict(list)
keepalive_threads = {}
web_server = None
ssh_server = None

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
    """Manages SSH connections - both outgoing and incoming."""
    
    def __init__(self):
        self.outgoing_connections = {}  # Connections we initiate
        self.incoming_connections = {}   # Connections coming to us (SSH listener mode)
        self.keepalive_tasks = {}
        
    def create_connection(self, host, port, username, password=None, key_file=None):
        """Create an OUTGOING SSH connection (client mode)."""
        conn_id = hashlib.md5(f"out:{host}:{port}:{username}".encode()).hexdigest()[:8]
        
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
                self.outgoing_connections[conn_id] = {
                    'client': client,
                    'host': host,
                    'port': port,
                    'username': username,
                    'connected': True,
                    'created_at': datetime.now().isoformat(),
                    'type': 'outgoing'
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
            self.outgoing_connections[conn_id] = {
                'client': None,
                'host': host,
                'port': port,
                'username': username,
                'connected': True,
                'created_at': datetime.now().isoformat(),
                'simulated': True,
                'type': 'outgoing'
            }
            log_message(f"Simulated SSH connection: {conn_id} -> {host}:{port}", "OKCYAN")
            return conn_id, None
    
    def add_incoming_connection(self, conn_id, channel, username, client_addr):
        """Add an INCOMING SSH connection (from SSH listener mode)."""
        self.incoming_connections[conn_id] = {
            'channel': channel,
            'username': username,
            'client_addr': client_addr,
            'connected': True,
            'created_at': datetime.now().isoformat(),
            'type': 'incoming'
        }
        log_message(f"INCOMING SSH connection: {conn_id} from {username}@{client_addr[0]}:{client_addr[1]}", "OKGREEN")
        
        # Start shell session for this connection
        self.start_shell_session(conn_id)
        return conn_id
    
    def start_shell_session(self, conn_id):
        """Start an interactive shell session for an incoming connection."""
        if conn_id not in self.incoming_connections:
            return
        
        channel = self.incoming_connections[conn_id]['channel']
        
        try:
            # Start a pseudo-shell
            channel.get_pty(term='xterm-256color', width=80, height=24)
            channel.invoke_shell()
            
            # Send welcome message
            welcome_msg = f"""

    ╔═══════════════════════════════════════════════════════════════════╗
    ║                                                                   ║
    ║     SeeSHELL SSH Listener - Blue Team Security Operations        ║
    ║     Session ID: {conn_id}                                         ║
    ║     Connected: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}                            ║
    ║                                                                   ║
    ║     All commands are being logged for security monitoring.       ║
    ║                                                                   ║
    ╚═══════════════════════════════════════════════════════════════════╝

    """
            channel.send(welcome_msg.encode())
            channel.send(b"$ ")
            
            # Start the session handler thread
            def session_handler():
                cmd_buffer = ""
                while conn_id in self.incoming_connections and self.incoming_connections[conn_id].get('connected'):
                    try:
                        if channel.exit_status_ready():
                            break
                        
                        # Check for data to read
                        if channel.recv_ready():
                            data = channel.recv(4096)
                            if data:
                                try:
                                    text = data.decode('utf-8', errors='replace')
                                    for char in text:
                                        if char == '\r' or char == '\n':
                                            # Execute command
                                            if cmd_buffer.strip():
                                                cmd = cmd_buffer.strip()
                                                log_command(conn_id, cmd)
                                                output = self._execute_local_command(cmd)
                                                channel.send(output.encode() if isinstance(output, str) else output)
                                            cmd_buffer = ""
                                            channel.send(b"\r\n$ ")
                                        elif char == '\x7f':  # Backspace
                                            if cmd_buffer and len(cmd_buffer) > 0:
                                                cmd_buffer = cmd_buffer[:-1]
                                                channel.send(b'\x08 \x08')
                                        elif ord(char) >= 32:  # Printable character
                                            cmd_buffer += char
                                            channel.send(data)  # Echo the character
                                except Exception as e:
                                    log_message(f"Session handler error: {e}", "WARNING")
                    except Exception as e:
                        log_message(f"Session error for {conn_id}: {e}", "WARNING")
                        break
                
                # Connection closed
                if conn_id in self.incoming_connections:
                    self.incoming_connections[conn_id]['connected'] = False
                    log_message(f"Session closed: {conn_id}", "WARNING")
            
            thread = threading.Thread(target=session_handler, daemon=True)
            thread.start()
            self.keepalive_tasks[conn_id] = thread
            
        except Exception as e:
            log_message(f"Failed to start shell session: {e}", "FAIL")
    
    def _execute_local_command(self, cmd):
        """Execute a command locally and return output."""
        try:
            import subprocess
            result = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=5)
            return result.stdout + result.stderr
        except subprocess.TimeoutExpired:
            return f"Command timed out: {cmd}"
        except Exception as e:
            return f"Command failed: {e}"
    
    def start_keepalive(self, conn_id):
        """Start a keepalive thread for an outgoing connection."""
        if conn_id in self.keepalive_tasks and self.keepalive_tasks[conn_id].is_alive():
            return
            
        def keepalive_loop():
            while conn_id in self.outgoing_connections and self.outgoing_connections[conn_id].get('connected'):
                try:
                    if self.outgoing_connections[conn_id].get('client'):
                        transport = self.outgoing_connections[conn_id]['client'].get_transport()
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
        """Execute a command on an outgoing connection."""
        if conn_id not in self.outgoing_connections:
            return None, "Connection not found"
        
        conn = self.outgoing_connections[conn_id]
        if not conn.get('connected'):
            return None, "Connection not active"
        
        # Log the command
        log_command(conn_id, command)
        
        if conn.get('simulated') or not PARAMIKO_AVAILABLE:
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
    
    def execute_incoming_command(self, conn_id, command):
        """Execute a command on an incoming connection and get output."""
        if conn_id not in self.incoming_connections:
            return None, "Connection not found"
        
        conn = self.incoming_connections[conn_id]
        if not conn.get('connected'):
            return None, "Connection not active"
        
        channel = conn['channel']
        
        # Send command
        channel.send((command + "\n").encode())
        
        # Wait for output (simplified - in production you'd want better handling)
        time.sleep(0.2)
        
        output = b""
        while channel.recv_ready():
            output += channel.recv(4096)
        
        log_command(conn_id, command, output.decode('utf-8', errors='replace'))
        return output.decode('utf-8', errors='replace'), None
    
    def _simulate_command_output(self, command):
        """Generate simulated command output for demonstration."""
        cmd = command.strip().lower()
        
        if cmd == 'whoami':
            return 'seeshell-user'
        elif cmd == 'hostname':
            return 'seeshell-server'
        elif cmd == 'pwd':
            return '/home/seeshell-user'
        elif cmd == 'ls':
            return 'Documents  Downloads  Pictures  Music  Desktop'
        elif cmd == 'uname -a':
            return 'OpenBSD 7.2-beta GENERIC#1000 amd64 amd64'
        elif cmd == 'date':
            return datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        
        return f"$ {command}\n[SeeSHELL] Command executed"
    
    def disconnect(self, conn_id):
        """Disconnect a connection (either incoming or outgoing)."""
        # Check outgoing connections first
        if conn_id in self.outgoing_connections:
            if self.outgoing_connections[conn_id].get('client'):
                self.outgoing_connections[conn_id]['client'].close()
            self.outgoing_connections[conn_id]['connected'] = False
            del self.outgoing_connections[conn_id]
            log_message(f"Connection {conn_id} closed", "OKCYAN")
            return True
        
        # Check incoming connections
        if conn_id in self.incoming_connections:
            channel = self.incoming_connections[conn_id].get('channel')
            if channel:
                try:
                    channel.close()
                except:
                    pass
            self.incoming_connections[conn_id]['connected'] = False
            del self.incoming_connections[conn_id]
            log_message(f"Incoming connection {conn_id} closed", "OKCYAN")
            return True
        
        return False
    
    def get_connections(self):
        """Get list of all active connections (both incoming and outgoing)."""
        conn_list = []
        
        # Outgoing connections
        for conn_id, conn in self.outgoing_connections.items():
            conn_list.append({
                'id': conn_id,
                'type': 'outgoing',
                'host': conn['host'],
                'port': conn['port'],
                'username': conn['username'],
                'connected': conn.get('connected', False),
                'created_at': conn.get('created_at', 'Unknown')
            })
        
        # Incoming connections
        for conn_id, conn in self.incoming_connections.items():
            client_addr = conn.get('client_addr', ('unknown', 0))
            conn_list.append({
                'id': conn_id,
                'type': 'incoming',
                'host': client_addr[0],
                'port': client_addr[1],
                'username': conn.get('username', 'unknown'),
                'connected': conn.get('connected', False),
                'created_at': conn.get('created_at', 'Unknown')
            })
        
        return conn_list
    
    def get_command_history(self, conn_id=None):
        """Get command history."""
        if conn_id and conn_id in command_logs:
            return command_logs[conn_id]
        return dict(command_logs)


# Global connection manager
conn_manager = SSHConnectionManager()


# SSH Server Host Key Generator
def generate_ssh_host_key():
    """Generate an SSH host key if it doesn't exist."""
    if not SSH_KEY_FILE.exists():
        log_message("Generating SSH host key...", "OKCYAN")
        try:
            key = paramiko.RSAKey.generate(2048)
            key.write_private_key_file(str(SSH_KEY_FILE))
            os.chmod(str(SSH_KEY_FILE), 0o600)
            log_message(f"SSH host key generated: {SSH_KEY_FILE}", "OKGREEN")
        except Exception as e:
            log_message(f"Failed to generate SSH host key: {e}", "FAIL")
            return None
    return SSH_KEY_FILE


class SeeSSHServer(paramiko.ServerInterface):
    """SSH Server Interface for handling incoming connections."""
    
    def __init__(self, client_addr):
        self.client_addr = client_addr
        self.event = threading.Event()
        
    def check_channel_request(self, kind, chanid):
        """Allow shell and exec requests."""
        if kind in ('session', 'shell', 'exec'):
            return paramiko.OPEN_SUCCEEDED
        return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED
    
    def check_auth_password(self, username, password):
        """Authenticate user with password.
        
        For demo purposes, accepts any username/password.
        In production, you should validate against a user database.
        """
        log_message(f"Auth attempt: username={username}, password={password}", "OKBLUE")
        # Accept all connections for demo - customize this for production
        self.username = username
        self.event.set()
        return paramiko.AUTH_SUCCESSFUL
    
    def check_auth_publickey(self, username, key):
        """Authenticate user with public key."""
        log_message(f"Public key auth from {username}", "OKBLUE")
        self.username = username
        self.event.set()
        return paramiko.AUTH_SUCCESSFUL
    
    def get_allowed_authors(self):
        """Return allowed authentication methods."""
        return 'password,publickey'
    
    def check_channel_shell_request(self, channel):
        """Allow shell requests."""
        return True
    
    def check_channel_exec_request(self, channel, command):
        """Handle exec requests."""
        return True


class SSHListener:
    """SSH Server that listens for incoming SSH connections."""
    
    def __init__(self, host='0.0.0.0', port=2222):
        self.host = host
        self.port = port
        self.socket = None
        self.running = False
        self.server_key = None
        
    def start(self):
        """Start the SSH listener."""
        if not PARAMIKO_AVAILABLE:
            log_message("SSH listener requires paramiko library", "FAIL")
            return False
        
        # Generate host key
        key_file = generate_ssh_host_key()
        if not key_file:
            return False
        
        try:
            self.server_key = paramiko.RSAKey(filename=str(key_file))
        except Exception as e:
            log_message(f"Failed to load SSH host key: {e}", "FAIL")
            return False
        
        try:
            self.socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            self.socket.bind((self.host, self.port))
            self.socket.listen(5)
            self.socket.settimeout(1)  # Allow periodic checks for shutdown
            self.running = True
            log_message(f"SSH Listener started on {self.host}:{self.port}", "OKGREEN")
            log_message(f"Users can connect via: ssh username@{self.host} -p {self.port}", "OKCYAN")
            
            # Start listener thread
            thread = threading.Thread(target=self._listen_loop, daemon=True)
            thread.start()
            return True
            
        except Exception as e:
            log_message(f"Failed to start SSH listener: {e}", "FAIL")
            return False
    
    def _listen_loop(self):
        """Main listener loop accepting connections."""
        while self.running:
            try:
                sock, addr = self.socket.accept()
                log_message(f"New SSH connection from {addr[0]}:{addr[1]}", "OKGREEN")
                
                # Handle connection in separate thread
                thread = threading.Thread(
                    target=self._handle_connection,
                    args=(sock, addr),
                    daemon=True
                )
                thread.start()
                
            except socket.timeout:
                continue
            except Exception as e:
                if self.running:
                    log_message(f"SSH listener error: {e}", "WARNING")
    
    def _handle_connection(self, sock, addr):
        """Handle an incoming SSH connection."""
        try:
            # Create SSH transport
            transport = paramiko.Transport(sock)
            transport.add_server_key(self.server_key)
            
            # Create server interface
            server = SeeSSHServer(addr)
            
            # Start server
            try:
                transport.start_server(server=server, banner="SeeSHELL SSH Server v1.0")
            except Exception as e:
                log_message(f"SSH negotiation failed: {e}", "FAIL")
                transport.close()
                return
            
            # Wait for channel
            channel = transport.accept(30)
            if channel is None:
                log_message("No channel opened", "WARNING")
                transport.close()
                return
            
            # Get connection ID
            conn_id = hashlib.md5(f"in:{addr[0]}:{addr[1]}:{datetime.now().isoformat()}".encode()).hexdigest()[:8]
            
            # Wait for authentication
            server.event.wait(30)
            if not server.event.is_set():
                log_message("Authentication timeout", "WARNING")
                channel.close()
                transport.close()
                return
            
            # Get username from authentication
            username = getattr(server, 'username', 'user')
            
            # Add to connection manager
            conn_manager.add_incoming_connection(conn_id, channel, username, addr)
            
            # Wait for channel to close
            channel.loop()
            
        except Exception as e:
            log_message(f"SSH connection handler error: {e}", "WARNING")
        finally:
            try:
                sock.close()
            except:
                pass
    
    def stop(self):
        """Stop the SSH listener."""
        self.running = False
        if self.socket:
            try:
                self.socket.close()
            except:
                pass
        log_message("SSH Listener stopped", "WARNING")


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
            ssh_status = "running" if (ssh_server and ssh_server.running) else "stopped"
            self.send_json_response({
                'status': 'running',
                'connections': len(conn_manager.outgoing_connections) + len(conn_manager.incoming_connections),
                'incoming_connections': len(conn_manager.incoming_connections),
                'outgoing_connections': len(conn_manager.outgoing_connections),
                'ssh_listener': ssh_status,
                'ssh_host': ssh_server.host if ssh_server else '0.0.0.0',
                'ssh_port': ssh_server.port if ssh_server else SSH_PORT,
                'version': '2.0.0',
                'author': 'Caleb Drawhorn',
                'mode': 'SSH Listener & Manager'
            })
            return
        elif self.path == '/api/listener/status':
            self.send_json_response({
                'running': ssh_server.running if ssh_server else False,
                'host': ssh_server.host if ssh_server else SSH_HOST,
                'port': ssh_server.port if ssh_server else SSH_PORT
            })
            return
        
        # Serve static files
        return super().do_GET()
    
    def do_POST(self):
        """Handle POST requests."""
        global ssh_server
        
        if self.path == '/api/connections/create':
            # Create OUTGOING SSH connection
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
                conn_id = data.get('connection_id')
                command = data.get('command')
                
                # Determine connection type and execute accordingly
                if conn_id in conn_manager.incoming_connections:
                    output, error = conn_manager.execute_incoming_command(conn_id, command)
                else:
                    output, error = conn_manager.execute_command(conn_id, command)
                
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
        
        elif self.path == '/api/listener/start':
            # Start the SSH listener
            content_length = int(self.headers.get('Content-Length', 0))
            post_data = self.rfile.read(content_length)
            try:
                data = json.loads(post_data.decode('utf-8'))
                host = data.get('host', SSH_HOST)
                port = int(data.get('port', SSH_PORT))
                
                global ssh_server
                ssh_server = SSHListener(host=host, port=port)
                success = ssh_server.start()
                
                self.send_json_response({
                    'success': success,
                    'host': host,
                    'port': port,
                    'message': 'SSH Listener started' if success else 'Failed to start SSH Listener'
                })
            except Exception as e:
                self.send_json_response({'success': False, 'error': str(e)}, status=400)
            return
        
        elif self.path == '/api/listener/stop':
            # Stop the SSH listener
            if ssh_server:
                ssh_server.stop()
                ssh_server = None
            self.send_json_response({'success': True, 'message': 'SSH Listener stopped'})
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
        global ssh_server
        
        try:
            data = json.loads(message)
            msg_type = data.get('type')
            
            if msg_type == 'execute':
                conn_id = data.get('connection_id')
                command = data.get('command')
                
                # Determine connection type
                if conn_id in conn_manager.incoming_connections:
                    output, error = conn_manager.execute_incoming_command(conn_id, command)
                else:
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
            
            elif msg_type == 'listener_start':
                host = data.get('host', SSH_HOST)
                port = int(data.get('port', SSH_PORT))
                
                ssh_server = SSHListener(host=host, port=port)
                success = ssh_server.start()
                
                server.send_message(client, json.dumps({
                    'type': 'listener_status',
                    'running': success,
                    'host': host,
                    'port': port
                }))
            
            elif msg_type == 'listener_stop':
                if ssh_server:
                    ssh_server.stop()
                    ssh_server = None
                server.send_message(client, json.dumps({
                    'type': 'listener_status',
                    'running': False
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
    
    # Stop SSH listener
    global ssh_server
    if ssh_server:
        ssh_server.stop()
        ssh_server = None
    
    # Close all connections
    for conn_id in list(conn_manager.outgoing_connections.keys()):
        conn_manager.disconnect(conn_id)
    for conn_id in list(conn_manager.incoming_connections.keys()):
        conn_manager.disconnect(conn_id)
    
    global web_server
    if web_server:
        web_server.shutdown()
    
    sys.exit(0)


def main():
    """Main entry point for SeeSHELL."""
    global web_server, ssh_server
    
    print(COLORS['OKGREEN'] + r"""
    ╔═══════════════════════════════════════════════════════════════════╗
    ║                                                           ║
    ║     ████████╗███████╗██████╗ ███╗   ███╗██╗███╗   ██╗     ║
    ║     ╚══██╔══╝██╔════╝██╔══██╗████╗ ████║██║████╗  ██║     ║
    ║        ██║   █████╗  ██████╔╝██╔████╔██║██║██╔██╗ ██║     ║
    ║        ██║   ██╔══╝  ██╔══██╗██║╚██╔╝██║██║██║╚██╗██║     ║
    ║     ███████╗███████╗██║  ██║██║ ╚═╝ ██║██║██║ ╚████║     ║
    ║     ╚══════╝╚══════╝╚═╝  ╚═╝╚═╝     ╚═╝╚═╝╚═╝  ╚═══╝     ║
    ║                                                           ║
    ║        SSH Connection Manager & LISTENER - By Caleb           ║
    ║        Blue Team Security Operations Tool                     ║
    ║                                                           ║
    ║        Features:                                            ║
    ║        • Manage outgoing SSH connections                    ║
    ║        • LISTEN for incoming SSH connections                ║
    ║        • Log all commands for security monitoring           ║
    ║        • Web GUI for easy management                       ║
    ║                                                           ║
    ╚═══════════════════════════════════════════════════════════╝
    """ + COLORS['ENDC'])
    
    print(f"{COLORS['OKCYAN']}Initializing SeeSHELL...{COLORS['ENDC']}")
    
    # Setup signal handlers
    signal.signal(signal.SIGINT, signal_handler)
    signal.signal(signal.SIGTERM, signal_handler)
    
    # Ensure directories exist
    ensure_directories()
    
    # Check paramiko availability
    if not PARAMIKO_AVAILABLE:
        print(f"{COLORS['WARNING']}WARNING: paramiko not installed. SSH listener will not work.{COLORS['ENDC']}")
        print(f"{COLORS['WARNING']}Install with: pip install paramiko{COLORS['ENDC']}")
    
    # Create HTTP server
    try:
        web_server = socketserver.TCPServer((WEB_HOST, WEB_PORT), SeeSHELLHTTPRequestHandler)
        web_server.allow_reuse_address = True
        print(f"{COLORS['OKGREEN']}SeeSHELL Web GUI started successfully!{COLORS['ENDC']}")
        print(f"{COLORS['OKBLUE']}Web URL: http://127.0.0.1:{WEB_PORT}{COLORS['ENDC']}")
        
        # Auto-start SSH listener on 0.0.0.0:2222
        if PARAMIKO_AVAILABLE:
            print(f"{COLORS['OKCYAN']}Starting SSH Listener...{COLORS['ENDC']}")
            ssh_server = SSHListener(host=SSH_HOST, port=SSH_PORT)
            if ssh_server.start():
                print(f"{COLORS['OKGREEN']}SSH Listener active!{COLORS['ENDC']}")
                print(f"{COLORS['OKBLUE']}Users can connect via: ssh user@{SSH_HOST} -p {SSH_PORT}{COLORS['ENDC']}")
            else:
                print(f"{COLORS['FAIL']}Failed to start SSH Listener{COLORS['ENDC']}")
                ssh_server = None
        else:
            print(f"{COLORS['WARNING']}SSH Listener disabled (paramiko not available){COLORS['ENDC']}")
        
        print(f"{COLORS['WARNING']}Press Ctrl+C to stop{COLORS['ENDC']}")
        
        # Start WebSocket server if available
        try:
            from websocket_server import WebsocketServer
            ws_server = WebsocketServer(host=WEB_HOST, port=8081)
            ws_handler = WebSocketHandler()
            ws_server.set_fn_new_client(ws_handler.new_client)
            ws_server.set_fn_client_left(ws_handler.client_left)
            ws_server.set_fn_message_received(ws_handler.message_received)
            ws_thread = threading.Thread(target=ws_server.run_forever, daemon=True)
            ws_thread.start()
            print(f"{COLORS['OKCYAN']}WebSocket server started on port 8081{COLORS['ENDC']}")
        except ImportError:
            print(f"{COLORS['WARNING']}WebSocket server not available (install websocket-server){COLORS['ENDC']}")
        
        # Start HTTP server
        web_server.serve_forever()
        
    except OSError as e:
        if e.errno == 98:  # Address already in use
            print(f"{COLORS['FAIL']}Error: Port {WEB_PORT} is already in use{COLORS['ENDC']}")
            print(f"{COLORS['WARNING']}Try stopping other processes using port {WEB_PORT}{COLORS['ENDC']}")
        else:
            print(f"{COLORS['FAIL']}Failed to start server: {e}{COLORS['ENDC']}")
        sys.exit(1)
    except Exception as e:
        print(f"{COLORS['FAIL']}Server error: {e}{COLORS['ENDC']}")
        sys.exit(1)


if __name__ == "__main__":
    main()
