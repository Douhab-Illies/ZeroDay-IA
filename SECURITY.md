# Security policy

ZeroDay-AI is a research project. It is not hardened for production use and should not be the
only protection of a network.

## Supported versions

Only the latest release receives fixes.

## Reporting a vulnerability

Please do **not** open a public issue for a security problem (for example a crafted pcap file
that crashes the parser or makes it run code). Use GitHub's private
[vulnerability reporting](https://github.com/Douhab-Illies/ZeroDay-IA/security/advisories/new)
instead, with:

- the version (`zeroday-ai --version` or `pip show zeroday-ai`);
- the steps or the file needed to reproduce the problem;
- the impact you observed.

You should get an answer within a week. Detection misses (an attack that is not flagged) are not
vulnerabilities: they are welcome as regular issues.
