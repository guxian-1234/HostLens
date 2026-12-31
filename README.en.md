# HostLens

[中文](README.md) · [Validation](docs/VALIDATION.md) · [Security](SECURITY.md) · [MIT](LICENSE)

![Sampling health across six sources in the synthetic fixture](docs/assets/coverage.svg)

HostLens is a local personal endpoint monitor. It links process instances and TCP observations, compares file digests with prior snapshots and fixed references, and records when collection is incomplete. The dashboard and CLI messages are in Simplified Chinese.

### Windows protection preview in 2.3.1

Use **主动防护 → 只读预览** to inspect the scope of TCP rules without approval prompts or firewall changes. The local view only lists eligible peers. The offline demo uses a synthetic example. The status cards describe Defender only.

Run [CheckProtection.bat](CheckProtection.bat) to check PowerShell syntax and read local protection status without requesting elevation. Start the dashboard as an ordinary user. The **主动防护** page reads Microsoft Defender status and recent threat actions. Users may request quick or full scans, enable real-time monitoring, and enable network protection in block mode on supported systems. Defender handles remediation and quarantine under the existing system policy.

Manual firewall rules apply across applications to one observed public TCP peer and direction. Each change requires local confirmation and a Windows elevation request. Keep the original workspace to undo its rules. Settings and rules persist after exit. The offline HTML demonstration only simulates these flows. See the [Chinese guide](docs/DEFENSE.md) for safeguards and limitations.

### Try it without monitoring a device

Download [HostLens-Demo.html](HostLens-Demo.html) and open the saved file in a browser. All observations are fixtures. The demo is self-contained, blocks outgoing connections and resets on reload.

With Python 3.10+ in a source checkout, run [Test.bat](Test.bat) on Windows or use the first command below. Expect eight checks to pass. Open the newest HTML file in `TestResults`. These checks use temporary files and synthetic observations. They require no external packages and leave the live workspace untouched. Windows log permissions still need to be checked on the device.

The next commands run the file exercise separately and export a new demo.

```bash
python run.py --check --report
python -m hostlens --file-lab
python -m hostlens --export-demo preview.html
```

The exercise creates temporary text files, reads them with the production collector, checks the resulting rules and removes the fixture trees. The output file must be new.

### Run locally

In a virtual environment, install from this checkout and check prerequisites.

```bash
python -m pip install .
hostlens --doctor
hostlens --once
hostlens
```

Windows users can also launch `Start.bat` with a 64-bit Python installation. The launcher creates a virtual environment inside the checkout. The packaged CLI uses `~/HostLensData` while `run.py` and `Start.bat` keep the workspace in the source directory. Use `--home PATH` to choose a separate workspace. Press Ctrl+C to stop.

Open the local loopback link only on your own machine. Keep the URL, personal config, database and full reports private. Windows audit log access and Run key visibility depend on the current account. Linux supports process, TCP, file and hosts monitoring. Polling can miss short-lived activity. A finding needs human review.

### Check the evidence

- On Windows, the verification dialog can open the configured local `watch` folder. The server accepts no path parameter.
- A TCP detail links to the unique visible process in its snapshot when a start time is available. Refreshed snapshots require a new selection.
- When Windows Security cannot be read, missing observations use dashes and older records are labeled. The built-in replay uses nine synthetic records in an independent memory database. It tests four rules and deduplication without reading the local log.

### Design and validation

- A process identity includes its executable path, PID and start time. A saved alert retains its original observations after PID reuse.
- File matching requires two complete directory scans and a unique non-empty digest. Missing paths are not inferred from partial snapshots.
- The six-source dashboard separates missing observations from partial reads and failed attempts. Adjacent intervals with the same symptom are grouped for review. Select a group to locate the last affected column, then use arrow keys to step through observations. Its export contains only timing and aggregate status fields.
- SQLite transactions preserve the baseline and evidence together. Stale multi-event reviews roll back as a unit.

Run `python -m unittest discover -s tests` and `node --test tests/ui.test.cjs`. The optional browser suite checks the offline demo at six widths. See [Contributing](CONTRIBUTING.md) for the public file manifest and packaging process.
