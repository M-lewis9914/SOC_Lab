#!/usr/bin/env python3
import hashlib
import json
import secrets
import sys

user = sys.argv[1] if len(sys.argv) > 1 else "cli"
role = sys.argv[2] if len(sys.argv) > 2 else "approver"
token = secrets.token_urlsafe(32)
print("token (export SOC_API_TOKEN=...):", token)
print("API_TOKENS_JSON entry:", json.dumps({hashlib.sha256(token.encode()).hexdigest(): {"user": user, "role": role}}))
