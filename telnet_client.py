import telnetlib
import time
import threading

class TelnetSession:
    def __init__(self, ip, port, username, password):
        self.ip = ip
        self.port = port
        self.username = username
        self.password = password
        self.tn = None
        self.connected = False
        self.lock = threading.Lock()
        self.prompt = b'$ '

    def connect(self, timeout=12):
        try:
            self.tn = telnetlib.Telnet(self.ip, self.port, timeout=timeout)

            # Wait for something: login prompt, shell prompt, or MOTD
            idx, match, data = self.tn.expect(
                [b'login:', b'Login:', b'Username:', b'username:', b'user:',
                 b'# ', b'$ ', b'> ', b'~ #', b'~ $', b':/ #', b':/ $'],
                timeout=timeout
            )

            if match:
                matched_text = match.group(0)
                if matched_text in [b'login:', b'Login:', b'Username:', b'username:', b'user:']:
                    # Send username
                    self.tn.write(self.username.encode('ascii', errors='ignore') + b'\r\n')
                    time.sleep(0.8)

                    # Wait for password prompt
                    idx2, match2, _ = self.tn.expect(
                        [b'Password:', b'password:', b'Pass:', b'pass:', b'# ', b'$ ', b'> '],
                        timeout=6
                    )

                    if match2 and match2.group(0) in [b'Password:', b'password:', b'Pass:', b'pass:']:
                        self.tn.write(self.password.encode('ascii', errors='ignore') + b'\r\n')
                        time.sleep(1.0)

                        # Wait for shell prompt after login
                        idx3, match3, _ = self.tn.expect(
                            [b'# ', b'$ ', b'> ', b'~ #', b'~ $', b':/ #', b':/ $',
                             b'Login incorrect', b'login incorrect', b'denied'],
                            timeout=8
                        )

                        if match3 and match3.group(0) in [b'Login incorrect', b'login incorrect', b'denied']:
                            self.connected = False
                            return False

                # Flush any remaining MOTD/banner
                time.sleep(0.3)
                try:
                    self.tn.read_very_eager()
                except:
                    pass

            self.connected = True
            return True

        except Exception as e:
            self.connected = False
            self.tn = None
            return False

    def execute(self, command, timeout=15):
        if not self.tn or not self.connected:
            if not self.connect():
                return 'ERROR: Connection failed or authentication rejected'

        with self.lock:
            try:
                # Clear stale buffer
                try:
                    self.tn.read_very_eager()
                except:
                    pass

                # Send command
                self.tn.write(command.encode('ascii', errors='ignore') + b'\r\n')
                time.sleep(0.5)

                # Read response until prompt or timeout
                output = b''
                start = time.time()
                while time.time() - start < timeout:
                    try:
                        chunk = self.tn.read_very_eager()
                        if chunk:
                            output += chunk
                            # Check for shell prompt to know command finished
                            if any(p in output for p in [b'# ', b'$ ', b'> ']):
                                if output.count(b'\n') >= 2:
                                    time.sleep(0.2)
                                    output += self.tn.read_very_eager()
                                    break
                        else:
                            time.sleep(0.3)
                    except EOFError:
                        self.connected = False
                        break
                    except:
                        time.sleep(0.3)

                if not output:
                    try:
                        output = self.tn.read_some()
                    except:
                        pass

                # Decode and clean up
                result = output.decode('utf-8', errors='replace')

                # Remove the echoed command line
                lines = result.split('\n')
                cleaned = []
                for line in lines:
                    stripped = line.strip()
                    # Skip lines that are just the echoed command
                    if command.strip() in stripped and len(stripped) < len(command) + 5:
                        continue
                    # Skip the trailing prompt line
                    if stripped.rstrip().endswith('#') and len(stripped) < 8:
                        continue
                    if stripped.rstrip().endswith('$') and len(stripped) < 8:
                        continue
                    if stripped.rstrip().endswith('>') and len(stripped) < 8:
                        continue
                    cleaned.append(line)

                final = '\n'.join(cleaned).strip()
                return final if final else result.strip()

            except Exception as e:
                self.connected = False
                return f'ERROR: {str(e)}'

    def close(self):
        if self.tn:
            try:
                self.tn.close()
            except:
                pass
        self.tn = None
        self.connected = False


# Session pool: one connection per camera IP
_sessions = {}
_session_lock = threading.Lock()

def get_session(ip, username='admin', password='admin', port=23):
    with _session_lock:
        key = f'{ip}:{port}'
        if key in _sessions and _sessions[key].connected:
            return _sessions[key]
        session = TelnetSession(ip, port, username, password)
        session.connect(timeout=10)
        _sessions[key] = session
        return session

def execute_command(ip, command, username='admin', password='admin', port=23):
    session = get_session(ip, username, password, port)
    if not session.connected:
        return 'ERROR: Could not connect or authenticate. Creds wrong or telnet closed.'
    return session.execute(command, timeout=15)
