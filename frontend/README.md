# NetSafe - desktop app (Python / PySide6)

The presentation tier of NetSafe. It shows live packets and threats from the
backend (`python -m backend`), forwards Quarantine / Allow / Remove and the
capture controls to it, and draws the real activations of the trained MLP.

## Run (Windows, from `D:\NIDS`)
```bat
pip install -r frontend\requirements.txt
python frontend\main.py
```
- The UI starts the backend for you if it is not already running (output in
  `%APPDATA%\NetSafe\backend.log`) and stops it when you close the window.
- For live capture, open the terminal **as Administrator** and install Npcap;
  the backend inherits the UI's rights.
- `python frontend\main.py --demo` runs with simulated traffic, no backend.
- `python frontend\main.py --no-launch` only connects to a backend you started
  yourself (`python -m backend`); the token is read from `%APPDATA%\NetSafe\token.txt`.

## Using it
- START / PAUSE / STOP control the capture; the reticle spins while capturing.
  The dot at the top right shows whether the backend is online, and its mode.
- Click a packet for details (including the NIPS verdict). Click threats to
  select them, then Quarantine (block the source IP), Allow (add it to the
  allowlist) or Remove.
- Visualisation: pick a recently scored flow to see the MLP's activations
  layer by layer and its verdict. Selecting a threat first opens that flow.
- Settings (gear): packet source, interface, monitor / enforce mode, block
  duration, MLP thresholds, allowlist, and data clean-up. Changes apply at the
  next capture start.

## Files
| File | What it does |
|---|---|
| `main.py` | entry point, starts or finds the backend |
| `netsafe/sources.py` | `BackendSource`: polls the REST API in a background thread |
| `netsafe/controller.py` | capture state machine, forwards actions to the source |
| `netsafe/model.py` | data classes, threat categories, demo simulator |
| `netsafe/main_window.py` | main screen |
| `netsafe/dialogs.py` | Statistics, Visualisation, Settings, Packet details |
| `netsafe/widgets.py`, `theme.py`, `format.py` | HUD widget kit, colours, formatting |
| `fonts/` | Orbitron and Share Tech Mono (SIL Open Font License) |
