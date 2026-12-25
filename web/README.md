# NETSAFE web demo

A static page that runs the exported NETSAFE model in the visitor's browser.
There is no server and nothing to pay for: any host for plain files works.

- `index.html`, `style.css`, `app.js`: the main window
- `widgets.js`, `dialogs.js`: lists, steppers and the pop-up windows
- `model.js`: preprocessing and the MLP (same steps as `serve/inference.py`)
- `flows.js`: reads captures, builds flows, runs the rules of `nips/engine.py`
- `data/`: weights, rules and the built-in traffic
- `samples/`: files for trying the upload

Run it locally from the project root, then open http://localhost:8000

```powershell
python -m http.server 8000 --directory web
```

After exporting a new final model, rebuild the data files:

```powershell
python web/build_data.py
python web/build_capture.py
```

Live capture and blocking need the desktop app. The replayed flows are
excerpts of [CICIDS2017](https://www.unb.ca/cic/datasets/ids-2017.html):
Sharafaldin, Lashkari and Ghorbani, "Toward Generating a New Intrusion
Detection Dataset and Intrusion Traffic Characterization", ICISSP 2018.
