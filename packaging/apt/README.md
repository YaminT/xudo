# Publishing an apt repository

This repository contains build and signing tools only; nothing is published.
The owner must provide a host (GitHub Pages in a separate repository is a
reasonable static option; release assets cannot hold this directory layout),
the OpenPGP signing key and its custody and rotation plan, and the person or
workflow responsible for publishing. The private key is supplied to GnuPG at
publish time and is never stored in this repository. An archive keyring package
is a separate owner decision.
