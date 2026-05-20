import sys
sys.path.insert(0, r'.')
from telnet_client import TelnetSession

pubkey = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAACAQDPLACEHOLDERKEYONLYFORPUBLICTEMPLATE sanitized@example-host"

# Escape single quotes for Python string
escaped = pubkey.replace("'", "'\\''")

print("Connecting as root...")
tn = TelnetSession('192.0.2.10', 23, 'root', 'CHANGE_ME')
if tn.connect(timeout=10):
    print("Connected to camera as root!")
    
    cmd = "python -c \"open('/root/.ssh/authorized_keys','w').write('" + escaped + "')\""
    r = tn.execute(cmd, timeout=15)
    print("Write:", r)
    
    r = tn.execute('chmod 600 /root/.ssh/authorized_keys', timeout=8)
    print("Chmod:", r)
    
    r = tn.execute('wc -c /root/.ssh/authorized_keys', timeout=8)
    print("Size check:", r)
    
    r = tn.execute('head -c 80 /root/.ssh/authorized_keys', timeout=8)
    print("First 80 chars:", r)
    
    tn.close()
    print("\n=== SSH ACCESS READY ===")
    print("ssh -i C:\\Users\\flag\\.ssh\\camera_key root@192.0.2.10")
else:
    print("Root connection failed")
