import sys
sys.path.insert(0, r'.')
from telnet_client import TelnetSession

pubkey = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAACAQDPLACEHOLDERKEYONLYFORPUBLICTEMPLATE sanitized@example-host"

# Try root first
print("Trying root/CHANGE_ME...")
tn = TelnetSession('192.0.2.10', 23, 'root', 'CHANGE_ME')
if tn.connect(timeout=10):
    print("Connected as root!")
    r = tn.execute('mkdir -p /root/.ssh', timeout=10)
    print("mkdir:", r)
    # Write key line by line to avoid escaping
    r = tn.execute('cat > /root/.ssh/authorized_keys << EOF\n' + pubkey + '\nEOF', timeout=10)
    print("key write:", r)
    r = tn.execute('chmod 700 /root/.ssh && chmod 600 /root/.ssh/authorized_keys', timeout=10)
    print("chmod:", r)
    r = tn.execute('cat /root/.ssh/authorized_keys', timeout=10)
    print("Verify:", r)
    tn.close()
else:
    print("Root login failed, trying admin...")
    tn2 = TelnetSession('192.0.2.10', 23, 'admin', 'admin')
    if tn2.connect(timeout=10):
        print("Connected as admin")
        r = tn2.execute('echo hack123 | su -c "mkdir -p /root/.ssh"', timeout=10)
        print(r)
        tn2.close()
    else:
        print("All failed")
