#!/bin/sh
# scale up: 5MB / 50MB / 500MB
python3 - <<'EOF'
import sys; sys.path.insert(0, '..')
from generate_payloads import make_xlsb
for mb in (5, 50, 500):
    make_xlsb(f'size_{mb}MB.xlsb', b'\x00' * (mb*1024*1024))
EOF
