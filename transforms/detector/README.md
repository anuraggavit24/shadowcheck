# shadowcheck-detector

Per-vehicle consistency checks and the challenge-response loop. See the main [README](../../README.md)
for what it checks, how to run it, the message types and the limits.

Entry point: `main.py` (configured by environment variables; see `deploy/shadowcheck_detector_envs.json`).
Pure logic, no I/O: `detector.py` (`Detector.process(msg, now) -> events`) and `challenge.py`.
