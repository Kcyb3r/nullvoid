#!/bin/bash
pip3 install -r requirements.txt --break-system-packages
source venv/bin/activate
python3 nullvoid.py "$@"
