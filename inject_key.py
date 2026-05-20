import sys
sys.path.insert(0, r'.')
from telnet_client import execute_command as telnet_exec

pubkey = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAACAQDPLACEHOLDERKEYONLYFORPUBLICTEMPLATE sanitized@example-host"

cmds = [
    'mkdir -p /root/.ssh',
    'echo "' + pubkey.replace('"', '\\"') + '" > /root/.ssh/authorized_keys',
    'chmod 700 /root/.ssh',
    'chmod 600 /root/.ssh/authorized_keys',
    'cat /root/.ssh/authorized_keys',
]

for cmd in cmds:
    print(f'--- {cmd[:60]}... ---')
    result = telnet_exec('192.0.2.10', cmd, 'admin', 'CHANGE_ME', 23)
    print(result)
    print()
