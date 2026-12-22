# Public trust compatibility data

The compiled bootstrap expects an explicit OpenSSL rejection object. The included
PEM is the public emSign ECC Root CA - G3 certificate, not a key or a private
configuration item. Its DER SHA-256 fingerprint is
`86A1ECBA089C4A8D3BBE2734C612BA341D813E043CF9E8A862CD5C57A36BBE6B`.

Sources: public [certificate](https://github.com/openjdk/jdk26u/blob/master/src/java.base/share/data/cacerts/emsigneccrootcag3)
and [compromise advisory](https://developer.amazon.com/apps-and-games/blogs/2026/12/compromised-emudhra-certificate-authorities).
The runner reconstructs an OpenSSL distrust object with `anyExtendedKeyUsage`,
checks the fingerprint and verifies that the certificate is rejected before use.
The standard operating-system CA store remains enabled. No trust bypass,
private source, private state or TLS session keys are distributed.
