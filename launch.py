import subprocess
import time
import sys
import os

os.chdir(r'.')
p = subprocess.Popen([sys.executable, 'server.py'], 
                     stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                     text=True, bufsize=1)

time.sleep(3)
print('SERVER STARTED - go to http://localhost:5000', flush=True)

try:
    for line in p.stdout:
        print(line, end='', flush=True)
except KeyboardInterrupt:
    p.terminate()
