# Demo Plan for ARES Security Pipeline

## Roles
- Server machine (Raspberry Pi): runs the FastAPI backend.
- Client laptop: sends normal requests and invalid-auth requests.
- Attacker laptop: sends burst traffic and oversized payloads.

## Folder layout
- client_scripts/ - normal client traffic generator
- server_scripts/ - server runner for protected/unprotected mode
- attacker_scripts/ - attack simulation generator

## Server commands
From the repository root:

```bash
C:/Users/strka/AppData/Local/Programs/Python/Python310/python.exe server_scripts/run_server.py
```

To run without protection:

```bash
$env:ARES_PROTECTION_ENABLED="0"
C:/Users/strka/AppData/Local/Programs/Python/Python310/python.exe server_scripts/run_server.py
```

## Client commands
```bash
C:/Users/strka/AppData/Local/Programs/Python/Python310/python.exe client_scripts/client_demo.py
```

## Attacker commands
```bash
C:/Users/strka/AppData/Local/Programs/Python/Python310/python.exe attacker_scripts/attack_demo.py
```

## Demo comparison
1. Start server in protected mode and run the client and attacker scripts.
2. Stop the server.
3. Start the server in unprotected mode.
4. Run the same scripts again.
5. Compare the outcomes: protected mode should reject abuse and invalid auth while unprotected mode will allow the same requests through.
