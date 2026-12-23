# Lab Setup (your private hacking playground)

All targets bind to `127.0.0.1` → only your Mac can reach them. Nothing is exposed to your Wi-Fi.

## Start the lab
```bash
cd lab     # from the project folder
docker compose up -d juiceshop dvwa
```
- Juice Shop → http://127.0.0.1:3000
- DVWA → http://127.0.0.1:8081 (login `admin` / `password`, then click "Create / Reset Database")

## Metasploitable 2 (best scanner target, heavier)
This image is x86. On Apple Silicon (arm64) Macs, Docker emulates it, so it is slow to boot.
```bash
docker compose --profile heavy up -d metasploitable
```
Ports are mapped onto 127.0.0.1 with a `20000+` prefix (e.g. FTP 21 → 20021) so they don't clash with your Mac's real services.

## Stop everything
```bash
docker compose --profile heavy down
```

## Scan it with VulnScout
```bash
cd ..      # back to the project folder
python3 -m vulnscout 127.0.0.1 -p 3000,8081,20021,20022,20080
```
