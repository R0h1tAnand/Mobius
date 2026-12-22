# Security policy

Mobius reads untrusted app files. A crafted file that executes code, writes
outside its workspace or gets a command injected into Mobius output is a
vulnerability.

Report it through GitHub's private vulnerability reporting on this repository,
not in a public issue. Include the version, the steps and a minimal file.

The dashboard has no login and is meant to listen on 127.0.0.1 only.
