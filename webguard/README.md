# WebGuard
Needs Python 3.10+. Run inside this folder:

    pip install -r requirements.txt
    uvicorn app:app

Open http://127.0.0.1:8000

To scan a local lab such as OWASP Juice Shop, set ALLOW_PRIVATE=1 before starting
(PowerShell: $env:ALLOW_PRIVATE="1"). Never enable it on a shared server.

No login yet: keep it on your own computer.
