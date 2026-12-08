# Security

Planck sits on your network and answers every DNS query, so security reports are welcome.

Please report vulnerabilities privately through GitHub: **Security → Report a vulnerability**
on this repository. Don't open a public issue for them.

Useful details: the firmware version (shown in `docs/manifest.json` / the release), whether
the board runs in Home or Travel mode, and steps to reproduce.

Known limits, by design for now: the dashboard is served over plain HTTP on your local
network, and passwords are stored in plain text on the device's flash. Change the default
admin password (`admin123`) and the hotspot password (`Planck123`) after flashing.
